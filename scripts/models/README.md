# Script quản lý model local

`start_local_model.ps1`, `stop_local_model.ps1`, `model_storage.ps1` phục vụ lifecycle.
`setup_local_models.ps1`, `download_pinned_model.py` chỉ dùng khi cài/tải model, không tự chạy qua dashboard.
Manifest đọc từ `config/models/`; model và llama.cpp đã cài giữ nguyên trong `D:\AI_model`.

Chạy toàn hệ thống từ thư mục gốc bằng `run.ps1`. Không cần `local-model-lab/`.
Các script kiểm tra SHA256, phạm vi đường dẫn và PID/start time; không thay thế tiến trình đang chạy ngoài phiên sở hữu.
