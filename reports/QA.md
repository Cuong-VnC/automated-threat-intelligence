# Kiểm thử ngoại tuyến ban đầu · v1.0

Kết quả của các phiên bản sau nằm trong [đánh giá v1.2](../docs/v12.md) và [kiểm thử Online v1.3](../docs/v13.md).

**Phạm vi đã chạy** trên Windows với Python 3.11, SQLite, Streamlit và Microsoft Edge. Bản demo hoạt động trên giao diện tiếng Việt. Không có khóa API thật trong môi trường thử.

| Hạng mục | Kết quả |
|---|---|
| Pytest | 73 ca đạt. Bao gồm nhận dạng, dữ liệu hạn chế, kiểm tra phiên bản, cache, chấm điểm, xuất tệp, phục hồi, HTTP giả lập và giới hạn truy vấn. |
| Tích hợp | 7 tệp đầu ra Project 1, 11 cảnh báo, mã cảnh báo và bằng chứng giữ nguyên. Có 1 bộ đầu vào rỗng. |
| Dữ liệu thử | 20 IOC hợp lệ riêng biệt thuộc 5 loại, 4 dòng trùng, 3 dòng sai, 3 dòng hạn chế. Điểm ở cả 30 dòng khớp kỳ vọng. |
| Mức ưu tiên của bộ thử | 6 nghiêm trọng, 3 cao, 21 chưa xếp mức. Có 11 dòng Unknown. Hồ sơ thủ công không có mức gốc nên điểm dưới 25 không tự gán mức thấp. |
| Trình duyệt | Đã mở chi tiết, lưu nhận xét, tìm kiếm, chuyển trang, tải JSON và CSV, chạy lại bộ 30 dòng, tải tệp Project 1, kiểm tra danh sách đợt, mở so sánh, xem nguồn, bắt đầu và hủy bài đo. |
| Giới hạn mạng | Lượt kiểm tra Edge cuối ghi nhận 0 yêu cầu ngoài máy. Bật chế độ trực tuyến khi thiếu khóa không cho phép chạy. Kiểm thử tích hợp dùng bộ chặn DNS và kết nối mạng. |
| Điểm đã sửa | Mã băm chỉ gồm chữ số bị nhận nhầm là IP, mã hóa UTF-8 khi kiểm tra tệp tải trên Windows, biểu tượng tab yêu cầu tài nguyên bên ngoài. |

Đối chiếu trong [bảng đo tự động](validation.md). Các kết quả mô phỏng kiểm tra logic của chương trình. Chưa xác nhận API thật, tốc độ tra cứu thật, thời gian thao tác của chuyên viên hay độ chính xác trên sự cố thực. Không có dữ liệu nhạy cảm nào cần gửi để chạy demo.

**Cách kiểm tra lại.** Chạy pytest và scripts/validate.py theo README. Khi thử giao diện, dùng bản demo cục bộ riêng vì kịch bản có ghi một nhận xét thử. Để so sánh tốc độ thủ công, hoàn thành ít nhất 3 lượt trên màn hình Đo thời gian. Kết quả của từng người được giữ trong phiên đến khi tải xuống.
