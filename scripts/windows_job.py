"""Own Windows process trees without killing services by name or port.

Suspended creation closes the spawn/assignment race. Only this supervisor holds
the non-inheritable job handle: even an abrupt supervisor exit closes the job.
Children share the console in separate process groups, so the supervisor can
translate Ctrl+C into a targeted, graceful Ctrl+Break before the final job stop.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes as w
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
from typing import Mapping, Sequence

if os.name != "nt":
    raise ImportError("Windows Job Objects require Windows")

import msvcrt

kernel = ctypes.WinDLL("kernel32", use_last_error=True)
SIZE_T = ctypes.c_size_t
ULONG_PTR = ctypes.c_size_t


class STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR),
        ("lpTitle", w.LPWSTR), ("dwX", w.DWORD), ("dwY", w.DWORD),
        ("dwXSize", w.DWORD), ("dwYSize", w.DWORD), ("dwXCountChars", w.DWORD),
        ("dwYCountChars", w.DWORD), ("dwFillAttribute", w.DWORD),
        ("dwFlags", w.DWORD), ("wShowWindow", w.WORD), ("cbReserved2", w.WORD),
        ("lpReserved2", ctypes.POINTER(w.BYTE)),
        ("hStdInput", w.HANDLE), ("hStdOutput", w.HANDLE), ("hStdError", w.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE),
                ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]


class BASIC_LIMIT(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong), ("LimitFlags", w.DWORD),
        ("MinimumWorkingSetSize", SIZE_T), ("MaximumWorkingSetSize", SIZE_T),
        ("ActiveProcessLimit", w.DWORD), ("Affinity", ULONG_PTR),
        ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class EXTENDED_LIMIT(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", BASIC_LIMIT), ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", SIZE_T), ("JobMemoryLimit", SIZE_T),
                ("PeakProcessMemoryUsed", SIZE_T), ("PeakJobMemoryUsed", SIZE_T)]


kernel.CreateJobObjectW.argtypes = [w.LPVOID, w.LPCWSTR]
kernel.CreateJobObjectW.restype = w.HANDLE
kernel.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
kernel.SetInformationJobObject.restype = w.BOOL
kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
kernel.AssignProcessToJobObject.restype = w.BOOL
kernel.IsProcessInJob.argtypes = [w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL)]
kernel.IsProcessInJob.restype = w.BOOL
kernel.QueryInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD)]
kernel.QueryInformationJobObject.restype = w.BOOL
kernel.CreateProcessW.argtypes = [w.LPCWSTR, w.LPWSTR, w.LPVOID, w.LPVOID,
                                w.BOOL, w.DWORD, w.LPVOID, w.LPCWSTR,
                                ctypes.POINTER(STARTUPINFO), ctypes.POINTER(PROCESS_INFORMATION)]
kernel.CreateProcessW.restype = w.BOOL
kernel.ResumeThread.argtypes = [w.HANDLE]
kernel.ResumeThread.restype = w.DWORD
kernel.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
kernel.TerminateProcess.restype = w.BOOL
kernel.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
kernel.TerminateJobObject.restype = w.BOOL
kernel.CloseHandle.argtypes = [w.HANDLE]
kernel.CloseHandle.restype = w.BOOL
kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
kernel.WaitForSingleObject.restype = w.DWORD
kernel.GetExitCodeProcess.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
kernel.GetExitCodeProcess.restype = w.BOOL
kernel.GenerateConsoleCtrlEvent.argtypes = [w.DWORD, w.DWORD]
kernel.GenerateConsoleCtrlEvent.restype = w.BOOL
kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
kernel.OpenProcess.restype = w.HANDLE


def _checked(result):
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    return result


@dataclass
class OwnedProcess:
    pid: int
    handle: int

    def poll(self) -> int | None:
        status = kernel.WaitForSingleObject(self.handle, 0)
        if status == 258:  # WAIT_TIMEOUT
            return None
        if status != 0:
            raise ctypes.WinError(ctypes.get_last_error())
        code = w.DWORD()
        _checked(kernel.GetExitCodeProcess(self.handle, ctypes.byref(code)))
        return code.value

    def send_break(self) -> bool:
        # Never broadcast to group 0: that would interrupt the user's shell.
        return self.poll() is None and bool(kernel.GenerateConsoleCtrlEvent(1, self.pid))

    def close(self) -> None:
        if self.handle:
            kernel.CloseHandle(self.handle)
            self.handle = 0


class WindowsJob:
    def __init__(self):
        self.handle = _checked(kernel.CreateJobObjectW(None, None))
        self.processes: list[OwnedProcess] = []
        limits = EXTENDED_LIMIT()
        limits.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
        try:
            _checked(kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
        except BaseException:
            kernel.CloseHandle(self.handle)
            self.handle = 0
            raise

    def spawn(self, argv: Sequence[str], *, cwd: Path, env: Mapping[str, str],
              stdout_path: Path, stderr_path: Path) -> OwnedProcess:
        if not self.handle:
            raise RuntimeError("Job is closed")
        info = PROCESS_INFORMATION()
        startup = STARTUPINFO()
        startup.cb = ctypes.sizeof(startup)
        startup.dwFlags = 0x100  # STARTF_USESTDHANDLES; shared console, no extra window
        environment = ctypes.create_unicode_buffer(
            "\0".join(f"{key}={value}" for key, value in sorted(env.items(), key=lambda pair: pair[0].upper())) + "\0")
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline([str(item) for item in argv]))
        with open(os.devnull, "rb") as stdin, stdout_path.open("ab") as stdout, stderr_path.open("ab") as stderr:
            handles = [msvcrt.get_osfhandle(stream.fileno()) for stream in (stdin, stdout, stderr)]
            startup.hStdInput, startup.hStdOutput, startup.hStdError = handles
            try:
                for handle in handles:
                    os.set_handle_inheritable(handle, True)
                # Assignment happens before the first instruction or descendant spawn.
                _checked(kernel.CreateProcessW(str(argv[0]), command, None, None, True,
                                               0x4 | 0x200 | 0x400, environment, str(cwd),
                                               ctypes.byref(startup), ctypes.byref(info)))
            finally:
                for handle in handles:
                    os.set_handle_inheritable(handle, False)
        try:
            _checked(kernel.AssignProcessToJobObject(self.handle, info.hProcess))
            if kernel.ResumeThread(info.hThread) == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error())
        except BaseException:
            kernel.TerminateProcess(info.hProcess, 1)
            kernel.CloseHandle(info.hProcess)
            raise
        finally:
            kernel.CloseHandle(info.hThread)
        process = OwnedProcess(info.dwProcessId, info.hProcess)
        self.processes.append(process)
        return process

    def track(self, pid: int) -> OwnedProcess:
        """Monitor a descendant only after verifying it belongs to this job."""
        handle = _checked(kernel.OpenProcess(0x100000 | 0x1000, False, pid))
        member = w.BOOL()
        try:
            _checked(kernel.IsProcessInJob(handle, self.handle, ctypes.byref(member)))
            if not member.value:
                raise RuntimeError("Started model is outside the launcher job; ownership check failed")
        except BaseException:
            kernel.CloseHandle(handle)
            raise
        process = OwnedProcess(pid, handle)
        self.processes.append(process)
        return process

    def live_pids(self) -> set[int]:
        """Include redirector descendants, even after the launch process exits."""
        capacity = 32
        while True:
            class PROCESS_LIST(ctypes.Structure):
                _fields_ = [("assigned", w.DWORD), ("listed", w.DWORD),
                            ("pids", ULONG_PTR * capacity)]

            listing = PROCESS_LIST()
            returned = w.DWORD()
            if kernel.QueryInformationJobObject(self.handle, 3, ctypes.byref(listing),
                                                ctypes.sizeof(listing), ctypes.byref(returned)):
                return set(listing.pids[:listing.listed])
            error = ctypes.get_last_error()
            if error != 234:  # ERROR_MORE_DATA, a descendant started meanwhile.
                raise ctypes.WinError(error)
            capacity = max(capacity * 2, listing.assigned + 16)

    def terminate(self) -> None:
        if self.handle:
            _checked(kernel.TerminateJobObject(self.handle, 1))

    def close(self) -> None:
        if self.handle:
            kernel.CloseHandle(self.handle)
            self.handle = 0
        for process in self.processes:
            process.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
