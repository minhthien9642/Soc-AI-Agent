# SOC dashboard local

Dashboard chạy cùng origin với Python API. Từ thư mục gốc chạy `run-soc.ps1`, sau đó mở `http://127.0.0.1:8000`.

Lần đầu đăng nhập bằng `SOC_RUNTIME_API_KEY` trong `.env`; sau đó tạo tài khoản analyst/responder riêng trong trang Tài khoản & quyền. Không dùng n8n API key để đăng nhập. Phiên dùng cookie HttpOnly, không lưu key trong localStorage.

Các trang vận hành: tổng quan, case, alert & lịch sử phân tích, execution graph, phản ứng & phê duyệt, nguồn dữ liệu & tool, audit, hệ thống, tài khoản. Các thao tác ghi dữ liệu đi qua API kiểm tra quyền; dashboard không truy cập trực tiếp SQLite.

Execution graph có ba chế độ:

- **Pipeline SOC:** các nhánh do backend cung cấp, kèm trạng thái đã quan sát.
- **Agent graph:** vòng quyết định, policy, các tool thực tế, xác minh và báo cáo.
- **Từng lần thực thi:** mỗi node là một invocation có step ID; chỉ nối quan hệ `parent_step_id` đã lưu.

Chọn node để xem tham số, quyết định JSON, observation, nguồn evidence, lỗi và thời gian. Có phát lại trace, lọc sự kiện, phóng lớn và xuất JSON/Markdown. Phát lại chỉ đọc lịch sử; nút Phân tích lại tạo revision mới. Giải thích của model không phải bản ghi suy nghĩ nội bộ.

Trang nguồn dữ liệu hiển thị hàng đợi Python → n8n, work item đã định tuyến và dead letter. “Đã định tuyến” không tự có nghĩa đã gửi thành công ra ngoài; biên nhận chuyển giao được lưu riêng trong trang hệ thống.

Để build sau khi thay đổi giao diện:

```powershell
cd viewer
npm install
npm run build
npm test
```

Backend phục vụ `viewer/dist/` cùng origin với `/api`. `npm install` chỉ cần khi chưa có dependencies hoặc khi package thay đổi. Không có model được tải bởi các lệnh này.

Để phát triển riêng: chạy backend tại `http://127.0.0.1:8000`, sau đó `npm run dev`. Vite proxy `/api` về backend.

Mọi bộ đếm và bảng lấy từ dữ liệu backend. Không tự sinh alert, kết luận, điểm chất lượng model hay số đo vận hành mẫu.
