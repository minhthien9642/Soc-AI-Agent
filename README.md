# SOC AI Agent

Nền tảng hỗ trợ vận hành Security Operations Center (SOC), tiếp nhận cảnh báo bảo mật, thu thập ngữ cảnh và bằng chứng, hỗ trợ phân loại bằng AI, gom nhóm sự kiện thành case và cung cấp giao diện để analyst rà soát.

## Tính năng chính

- Tiếp nhận alert qua API và tích hợp OpenSearch Security Analytics.
- Triage hỗ trợ AI với kết quả có cấu trúc, bằng chứng và trạng thái cần analyst xem xét.
- Tương quan alert thành case, quản lý hàng đợi, lưu trữ SQLite và audit.
- Dashboard analyst, quy trình playbook n8n và tích hợp tra cứu threat intelligence tùy chọn.
- Trợ lý hỏi đáp SOC sử dụng dữ liệu đã lưu và truy xuất tài liệu.

## Kiến trúc

```mermaid
flowchart LR
  SIEM[OpenSearch / Security Analytics] -->|alerts| API[Python API]
  API --> DB[(SQLite)]
  API --> AI[AI triage and investigation]
  API --> CASE[Case correlation]
  API --> UI[Analyst dashboard]
  API --> N8N[n8n playbooks]
  AI --> TI[Optional threat intelligence]
```

## Yêu cầu

- Python 3.11–3.13
- PowerShell trên Windows (cho các script khởi chạy được cung cấp)
- `uv` để cài dependencies Python
- Node.js/npm nếu cần chạy giao diện và kiểm tra frontend
- Các dịch vụ ngoài như OpenSearch, n8n và model tương thích chỉ cần khi bật tích hợp tương ứng

## Bắt đầu nhanh (Windows)

```powershell
uv sync
Copy-Item .env.example .env
# Điền cấu hình cục bộ cần thiết trong .env
.\run.ps1
```

Sau khi khởi động, mở `http://127.0.0.1:8000`. Không commit `.env` hoặc thông tin xác thực vào repository.

## Cấu hình

Sao chép `.env.example` thành `.env`, sau đó cấu hình API keys, model, OpenSearch và tích hợp theo môi trường. Để trống hoặc tắt các tích hợp không sử dụng. Dữ liệu runtime, logs và cache là dữ liệu cục bộ, không thuộc source code.

## Kiểm tra

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
cd viewer
npm test
```

## Bố cục repository

- `src/socai/` — API, ingestion, triage, case correlation, storage và integrations.
- `viewer/` — giao diện web cho analyst.
- `scripts/` — tiện ích vận hành và khởi chạy.
- `config/` — cấu hình mẫu và manifest không nhạy cảm.
- `tests/` — unit tests.
- `n8n/` — tài liệu/tệp tích hợp n8n.

Tài liệu nội bộ, thí nghiệm và lab cục bộ (`docs/`, `experiments/`, `lab/`) được loại khỏi Git theo `.gitignore`.

## Phạm vi sử dụng

Đây là công cụ hỗ trợ analyst. Kết quả AI cần được kiểm chứng theo bằng chứng và quy trình của tổ chức; hệ thống không thay thế quyết định của analyst. Chỉ kết nối với dữ liệu và hạ tầng mà bạn được phép kiểm thử.
