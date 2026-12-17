# n8n

Ba workflow, sinh từ code (`src/socai/integrations/n8n.py`) và deploy bằng:

```powershell
.venv\Scripts\python.exe scripts\deploy_soc_n8n.py --deploy
```

| Workflow | Kích hoạt | Việc làm |
|---|---|---|
| SOC Alert Triage Playbook | `POST /webhook/soc-ai` (header `X-SOC-Ingest-Key`) | Kiểm tra alert → lưu vào runtime → tra AbuseIPDB/VirusTotal → **Wait** tới khi runtime gọi lại với kết luận AI → phân loại 4 hướng (khẩn / chờ analyst / hợp lệ / chưa đánh giá) → Telegram → ghi route |
| SOC Notify (Telegram) | `POST /webhook/soc-notify` | Runtime gửi báo cáo case; n8n giữ token Telegram |
| SOC Playbook Errors | Lỗi của playbook | Báo lỗi qua Telegram |

`workflows/` là bản xuất mới nhất (deploy tự ghi lại). Credential (khoá runtime, ingest, callback, AbuseIPDB, VirusTotal,
Telegram) được tạo từ `.env`, không ghi ra file.
