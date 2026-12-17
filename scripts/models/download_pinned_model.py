"""Download one approved, pinned local GGUF in bounded, resumable HTTPS ranges.

This script never installs or executes software. It leaves setup's .gguf.part
alone, retains its own chunks for resume/review, and publishes only after the
pinned SHA256 matches. Model storage must be explicitly selected.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid


LAB_ROOT = Path(__file__).resolve().parents[2]
MIB = 1024 * 1024
MAX_MODEL_BYTES = 8 * 1024**3
ALLOWED_HOSTS = frozenset({
    "huggingface.co", "cdn-lfs.huggingface.co", "cdn-lfs.hf.co",
    "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co", "cas-bridge.xethub.hf.co",
})


class DownloadError(RuntimeError):
    """Safe, URL-query-free download diagnostic."""


class RangeProtocolError(DownloadError):
    """A server did not honor an exact, bounded range request."""


class InterruptedTransfer(DownloadError):
    """A retriable transport interruption; retained bytes may be resumed."""


def validate_download_url(url: str) -> None:
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        permitted = (parsed.scheme == "https" and (host in ALLOWED_HOSTS or host.endswith(".hf.co"))
                     and parsed.port in (None, 443) and not parsed.username
                     and not parsed.password and not parsed.fragment)
    except ValueError:
        permitted = False
    if not permitted:
        raise DownloadError("Model URL or redirect is outside the approved HTTPS model hosts.")


class ApprovedRedirect(HTTPRedirectHandler):
    max_redirections = 5
    max_repeats = 2

    def redirect_request(self, request, response, code, message, headers, newurl):
        validate_download_url(newurl)
        return super().redirect_request(request, response, code, message, headers, newurl)


class RangeClient:
    def __init__(self, url, *, opener=None, validator=validate_download_url, timeout=60):
        validator(url)
        self.url, self.validator, self.timeout = url, validator, timeout
        self.opener = opener or build_opener(ProxyHandler({}), ApprovedRedirect())

    def _open(self, start, end):
        request = Request(self.url, headers={
            "Range": f"bytes={start}-{end}", "Accept-Encoding": "identity",
            "User-Agent": "SOC-local-model-trial/1.0",
        })
        try:
            response = self.opener.open(request, timeout=self.timeout)
        except HTTPError as exc:
            code = exc.code
            exc.close()
            if code in (429, 500, 502, 503, 504):
                raise InterruptedTransfer(f"Approved model host returned HTTP {code}.") from None
            raise RangeProtocolError(f"Approved model host returned HTTP {code}.") from None
        except (URLError, TimeoutError, OSError):
            raise InterruptedTransfer("Network connection to the approved model host was interrupted.") from None
        try:
            self.validator(response.geturl())
            # Check status before any read: a server ignoring Range must never
            # cause each worker to consume the entire multi-gigabyte file.
            if response.status != 206:
                raise RangeProtocolError("Server did not honor Range with HTTP 206; response body was not read.")
            return response
        except BaseException:
            response.close()
            raise

    @staticmethod
    def _validate_headers(response, start, end, total=None):
        match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("Content-Range", ""))
        if not match:
            raise RangeProtocolError("Missing or invalid finite Content-Range.")
        first, last, length = map(int, match.groups())
        expected = end - start + 1
        if (first, last) != (start, end) or not (0 < length <= MAX_MODEL_BYTES) or end >= length:
            raise RangeProtocolError("Content-Range does not match the requested bounded model range.")
        if total is not None and length != total:
            raise RangeProtocolError("Model length changed between range requests.")
        if response.headers.get("Content-Length") != str(expected):
            raise RangeProtocolError("Content-Length does not match the exact requested range.")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise RangeProtocolError("Compressed range bodies are not permitted.")
        return length

    def probe(self):
        with self._open(0, 0) as response:
            total = self._validate_headers(response, 0, 0)
            try:
                if len(response.read(2)) != 1:
                    raise InterruptedTransfer("The one-byte range probe was incomplete or oversized.")
            except (http.client.IncompleteRead, OSError, TimeoutError):
                raise InterruptedTransfer("The one-byte range probe was interrupted.") from None
            return total

    def blocks(self, start, end, total):
        with self._open(start, end) as response:
            self._validate_headers(response, start, end, total)
            remaining = end - start + 1
            try:
                while remaining:
                    block = response.read(min(MIB, remaining + 1))
                    if not block:
                        raise InterruptedTransfer("Range body ended before the announced length.")
                    if len(block) > remaining:
                        raise RangeProtocolError("Range body exceeded its announced length.")
                    remaining -= len(block)
                    yield block
                if response.read(1):
                    raise RangeProtocolError("Range body exceeded its announced length.")
            except (http.client.IncompleteRead, OSError, TimeoutError):
                raise InterruptedTransfer("Range body was interrupted; received bytes were preserved.") from None


def reject_links(path: Path) -> None:
    for item in (path, *path.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise DownloadError("A model path contains a symlink or junction; no files were replaced.")
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            raise DownloadError("A managed model file has multiple hard links; refusing to modify it.")


def storage_directory(raw: str | Path) -> Path:
    path = Path(raw)
    if not path.is_absolute() or ".." in path.parts or (os.name == "nt" and (
            path.drive.startswith("\\") or ":" in str(path)[2:])):
        raise DownloadError("Storage root must be an absolute local folder without traversal or streams.")
    path = Path(os.path.abspath(path))
    source = LAB_ROOT.absolute()
    if path == Path(path.anchor) or source == path or source.is_relative_to(path):
        raise DownloadError("Storage root cannot be a drive root, source folder, or source ancestor.")
    reject_links(path)
    if path.exists() and not path.is_dir():
        raise DownloadError("Storage root is an existing file.")
    return path


def contained(root: Path, relative: str | Path) -> Path:
    part = Path(relative)
    if (part.is_absolute() or ".." in part.parts or ":" in str(part)
            or not str(part) or str(part) == "."):
        raise DownloadError("Managed paths must be relative and cannot escape model storage.")
    path = root / part
    if not path.is_relative_to(root):
        raise DownloadError("Managed path escapes model storage.")
    reject_links(path)
    return path


def file_sha256(path: Path) -> str:
    reject_links(path)
    if not path.is_file():
        raise DownloadError("Expected a regular managed artifact file.")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(MIB), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_artifact(artifact):
    filename = artifact.get("filename", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.gguf", filename):
        raise DownloadError("The pinned model requires a single safe GGUF filename.")
    if not re.fullmatch(r"[0-9a-f]{64}", artifact.get("sha256", "")):
        raise DownloadError("The model requires a pinned SHA256.")
    if not re.fullmatch(r"[0-9a-f]{40}", artifact.get("revision", "")):
        raise DownloadError("The model requires a full pinned commit revision.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", artifact.get("repository", "")):
        raise DownloadError("The model requires a pinned repository.")
    expected = (f"https://huggingface.co/{artifact['repository']}/resolve/"
                f"{artifact['revision']}/{filename}")
    if artifact.get("download_url") != expected:
        raise DownloadError("Model URL does not match its pinned repository, revision and filename.")
    validate_download_url(expected)


def publish_no_replace(source: Path, destination: Path) -> None:
    reject_links(source)
    reject_links(destination)
    if os.name == "nt":
        # Windows rename fails when the destination already exists.
        source.rename(destination)
    else:
        os.link(source, destination)  # Atomic creation; cannot replace a destination.
        source.unlink()


@contextmanager
def exclusive_download_lock(chunks: Path):
    lock = chunks / "download.lock"
    reject_links(lock)
    token = uuid.uuid4().hex
    try:
        with lock.open("xb") as stream:
            stream.write(json.dumps({"pid": os.getpid(), "token": token}).encode("ascii"))
    except FileExistsError:
        raise DownloadError("A download lock already exists. Identify the old downloader before removing its stale lock.") from None
    try:
        yield
    finally:
        reject_links(lock)
        if lock.exists() and json.loads(lock.read_text(encoding="ascii")).get("token") == token:
            lock.unlink()  # Only this process's unique, contained lock file.


class Progress:
    def __init__(self, total, report):
        self.total, self.report = total, report
        self.lock, self.sizes = threading.Lock(), {}
        self.last = time.monotonic()

    def update(self, index, size, *, completed=False):
        with self.lock:
            self.sizes[index] = size
            now = time.monotonic()
            if completed or now - self.last >= 30:
                self.report(f"Received {sum(self.sizes.values()):,} / {self.total:,} bytes in resumable chunks.")
                self.last = now


def download_model(artifact, raw_storage, model_directory, *, workers=4, chunk_size=64*MIB,
                   client=None, report=print, seed_partial=None) -> Path:
    validate_artifact(artifact)
    if workers not in range(1, 9) or not (0 < chunk_size <= 128*MIB):
        raise DownloadError("Use one to eight workers and chunks no larger than 128 MiB.")
    root = storage_directory(raw_storage)
    contained(root, model_directory)
    target = contained(root, Path(model_directory) / artifact["filename"])
    if target.exists():
        if file_sha256(target) != artifact["sha256"]:
            raise DownloadError("Existing model has the wrong SHA256; it was preserved without a download.")
        report(f"Existing pinned model verified: {target}")
        return target
    client = client or RangeClient(artifact["download_url"])
    total = client.probe()  # No directories created if Range is unsupported.
    if artifact.get("size_bytes") is not None and total != artifact["size_bytes"]:
        raise DownloadError("The probed length differs from the pinned model size.")
    seed, seed_size = None, 0
    if seed_partial is not None:
        seed = Path(seed_partial)
        expected_seed = str(target) + ".part"
        if (not seed.is_absolute() or ".." in seed.parts
                or os.path.normcase(str(seed)) != os.path.normcase(expected_seed)):
            raise DownloadError("Seed must be the exact target GGUF's .part inside the selected model directory.")
        reject_links(seed)
        if not seed.is_file():
            raise DownloadError("The requested seed is not an existing regular partial file.")
        seed_size = seed.stat().st_size
        if seed_size > total:
            raise DownloadError("Seed partial is larger than the pinned model range; preserved without changes.")
    report(f"Range support verified; model size {total:,} bytes; workers={workers}; chunk={chunk_size:,} bytes.")
    chunks = contained(root, Path(model_directory) / f"{artifact['filename']}.chunks-{artifact['sha256'][:12]}")
    chunks.mkdir(parents=True, exist_ok=True)
    reject_links(chunks)
    plan = {"version": 1, "filename": artifact["filename"], "sha256": artifact["sha256"],
            "revision": artifact["revision"], "repository": artifact["repository"],
            "total_bytes": total, "chunk_bytes": chunk_size}
    progress, stopped = Progress(total, report), threading.Event()
    count = (total + chunk_size - 1) // chunk_size

    with exclusive_download_lock(chunks):
        metadata = chunks / "manifest.json"
        reject_links(metadata)
        if metadata.exists():
            if json.loads(metadata.read_text(encoding="utf-8")) != plan:
                raise DownloadError("Existing chunk manifest does not match this pinned download; preserved for review.")
        else:
            with metadata.open("x", encoding="utf-8") as stream:
                json.dump(plan, stream, indent=2)

        def chunk_paths(index):
            complete = contained(root, chunks.relative_to(root) / f"{index:05d}.chunk")
            partial = contained(root, chunks.relative_to(root) / f"{index:05d}.part")
            return complete, partial

        if seed is not None and seed_size:
            report(f"Reusing {seed_size:,} bytes from the existing curl prefix read-only; original partial is retained.")
            with seed.open("rb") as source:
                before = os.fstat(source.fileno())
                if before.st_size != seed_size:
                    raise DownloadError("Seed size changed before reuse; stop its identified writer before retrying.")
                for index in range((seed_size + chunk_size - 1) // chunk_size):
                    start = index * chunk_size
                    length = min(chunk_size, total - start)
                    available = min(length, seed_size - start)
                    complete, partial = chunk_paths(index)
                    # Preserve all existing downloader files. A shorter existing
                    # partial is resumed normally rather than overwritten by seed.
                    if complete.exists() or partial.exists():
                        continue
                    source.seek(start)
                    copied = 0
                    with partial.open("xb") as destination:
                        while copied < available:
                            block = source.read(min(MIB, available - copied))
                            if not block:
                                raise DownloadError("Seed ended before its announced prefix; received copies were retained.")
                            destination.write(block)
                            copied += len(block)
                            progress.update(index, copied)
                        destination.flush()
                        os.fsync(destination.fileno())
                    if copied == length:
                        publish_no_replace(partial, complete)
                    progress.update(index, copied, completed=copied == length)
                after = os.fstat(source.fileno())
                if after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
                    raise DownloadError("Seed changed during reuse; all files were preserved for review.")

        def transfer(index):
            start, end = index * chunk_size, min(total, (index + 1) * chunk_size) - 1
            length = end - start + 1
            complete, partial = chunk_paths(index)
            if complete.exists():
                if not complete.is_file() or complete.stat().st_size != length:
                    raise DownloadError("Existing completed chunk has an invalid size; preserved for review.")
                progress.update(index, length, completed=True)
                return
            for attempt in range(3):
                if stopped.is_set():
                    raise DownloadError("Another range failed; all received partial bytes were retained.")
                reject_links(partial)
                offset = partial.stat().st_size if partial.exists() else 0
                if offset > length or (partial.exists() and not partial.is_file()):
                    raise DownloadError("Existing partial chunk is invalid; preserved for review.")
                progress.update(index, offset)
                if offset == length:
                    publish_no_replace(partial, complete)
                    progress.update(index, length, completed=True)
                    return
                try:
                    with partial.open("ab") as stream:
                        for block in client.blocks(start + offset, end, total):
                            if stopped.is_set():
                                raise DownloadError("Another range failed; partial bytes were retained.")
                            stream.write(block)
                            offset += len(block)
                            progress.update(index, offset)
                        stream.flush()
                        os.fsync(stream.fileno())
                    if offset != length:
                        raise InterruptedTransfer("Completed range length is incorrect.")
                    publish_no_replace(partial, complete)
                    progress.update(index, length, completed=True)
                    return
                except InterruptedTransfer:
                    if attempt == 2:
                        raise
                    time.sleep(2**attempt)

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="model-range") as pool:
            futures = [pool.submit(transfer, index) for index in range(count)]
            try:
                for future in as_completed(futures):
                    future.result()
            except BaseException:
                stopped.set()
                for future in futures:
                    future.cancel()
                raise

        assembled = contained(root, Path(model_directory) / f".{artifact['filename']}.assemble-{uuid.uuid4().hex}.part")
        report("All chunks received; assembling and checking the pinned SHA256 before publication.")
        digest, written = hashlib.sha256(), 0
        with assembled.open("xb") as destination:
            for index in range(count):
                complete, _ = chunk_paths(index)
                with complete.open("rb") as source:
                    for block in iter(lambda: source.read(MIB), b""):
                        destination.write(block)
                        digest.update(block)
                        written += len(block)
            destination.flush()
            os.fsync(destination.fileno())
        if written != total or digest.hexdigest() != artifact["sha256"]:
            raise DownloadError(f"Assembled model failed pinned size/SHA256 verification; chunks and assembly preserved: {assembled}")
        publish_no_replace(assembled, target)
        report(f"Pinned model SHA256 verified and published without replacing files: {target}")
        report(f"Resumable chunks retained for optional later removal: {chunks}")
        return target


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage-root", required=True)
    parser.add_argument("--candidate", choices=("qwen", "gemma"), default="qwen")
    parser.add_argument("--manifest", type=Path,
                        default=LAB_ROOT / "config/models/candidates.json",
                        help="Pinned candidate manifest inside this project model lab")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=4)
    parser.add_argument("--chunk-mib", type=int, choices=(64, 128), default=64)
    parser.add_argument("--seed-partial", help="Read-only reuse of the exact target GGUF's existing .part prefix")
    args = parser.parse_args(argv)
    try:
        manifest_path = Path(os.path.abspath(args.manifest))
        if not manifest_path.is_relative_to((LAB_ROOT / "config/models").absolute()):
            raise DownloadError("Candidate manifest must remain inside this project model lab.")
        runtime_path = LAB_ROOT / "config/models/runtime.json"
        for source_path in (manifest_path, runtime_path):
            reject_links(source_path)
        candidates = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        selected = [entry for entry in candidates["candidates"] if entry["id"] == args.candidate]
        if len(selected) != 1:
            raise DownloadError(f"The project manifest must contain exactly one approved '{args.candidate}' candidate.")
        runtime = json.loads(runtime_path.read_text(encoding="utf-8-sig"))
        download_model(selected[0]["artifact"], args.storage_root, runtime["model_directory"],
                       workers=args.workers, chunk_size=args.chunk_mib*MIB,
                       report=lambda message: print(message, flush=True), seed_partial=args.seed_partial)
        return 0
    except KeyboardInterrupt:
        print("Interrupted. Received chunks are retained; no model was executed.", file=sys.stderr)
        return 130
    except (DownloadError, OSError, ValueError, KeyError, TypeError) as exc:
        # Do not print urllib exceptions or signed redirect URLs/query strings.
        message = str(exc) if isinstance(exc, DownloadError) else f"Local download operation failed ({type(exc).__name__}); files were preserved."
        print(f"ERROR: {message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
