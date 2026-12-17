# Manifest dùng khi vận hành

- `runtime.json`: phiên bản llama.cpp, vị trí runtime, DLL/ZIP đã pin và cấu hình nền.
- `candidates.json`: Qwen/Tini.
- `qwen-gemma.json`: Qwen/Gemma, Gemma là lựa chọn mặc định của launcher.

Ba file JSON được giữ nguyên byte khi chuyển từ lab, vì receipt cài đặt đối chiếu SHA256.
Không sửa trường `launch.context_tokens` trong manifest để tăng context; dùng:

```powershell
.\run.ps1 -Candidate gemma -ContextTokens 32768
```

Launcher và Python kiểm tra context thực tế của server. Context mặc định của `run.ps1` là 16384.
Gemma đang dùng runtime chung tại `D:\AI_model\soc-qwen3-4b`; không chuyển/xóa nguyên thư mục đó khi còn cần runtime.
