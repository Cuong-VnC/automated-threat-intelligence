# Demo Dấu Vết v1.4

Sau khi cài các thư viện theo [README](../README.md), chạy `python -m streamlit run app.py` trong thư mục dự án và mở [dashboard](http://127.0.0.1:8502). Các bước dưới đây dùng dữ liệu có sẵn. Có thể [xem ảnh các màn hình](Screenshots.md) ngay trên GitHub.

## 1. Kiểm tra một cảnh báo nhầm

Trong **Phân tích IOC**, chọn D120. Mẫu này đạt 70 điểm. VirusTotal cộng 20 và AbuseIPDB cộng 50. Địa chỉ thuộc hạ tầng CDN, nên cần biết tên miền đích và tiến trình trên máy trước khi đề xuất chặn.

Mở **Bước xác minh**, sau đó mở **Nhãn tham chiếu**. D120 là mẫu đối chiếu lấy từ GitHub Meta. Bấm **Xem tình huống** để đọc cách phân biệt điểm uy tín của địa chỉ với mức độ đáng ngờ của một kết nối cụ thể.

## 2. Đổi ngưỡng và kiểm tra ca bỏ sót

Trong **Thử ngưỡng**, đổi từ 50 xuống 45. Số mẫu phát hiện đúng tăng từ 46 lên 50. Mẫu cảnh báo nhầm duy nhất vẫn là D120. Chọn nhóm **Đổi nhóm** để kiểm tra D009, D060, D076 và D084.

Chọn **Bỏ sót · FN** và lọc theo SHA-256. Các mã băm trong nhóm này chưa có điểm. Thử hạ ngưỡng để kiểm tra vì sao chúng vẫn nằm ngoài danh sách cảnh báo. Tải CSV để so với [kết quả gốc](../reports/v13/online150.csv).

## 3. Đối chiếu ba sự kiện Windows

Trong **Điều tra log**, chọn lần lượt 1102, 4698 và 4104. Đối chiếu thời gian, mã bằng chứng và giả thuyết của từng sự kiện. Đây là log huấn luyện của Project 1. Cùng phiên đăng nhập và gần nhau về thời gian chưa đủ để kết luận có tấn công.

Ở sự kiện 4104, chọn hướng xử lý, ghi lý do và bấm **Lưu đánh giá**. Vào **Báo cáo**, chọn hai hoặc ba sự kiện. Bật **Kèm kết luận đã lưu** nếu cần, xem trước và tải tệp Markdown. [Báo cáo mẫu](../reports/v14/Dieu-tra-3-log.md) dùng cả ba sự kiện.

## 4. Kiểm tra luồng nhập dữ liệu

- **Nhập dữ liệu → 30 IOC mẫu → Bắt đầu phân tích** cho 20 chỉ dấu riêng, bốn dòng trùng, ba dòng sai và ba dòng giữ nội bộ. Nhập lại để kiểm tra bộ nhớ đệm.
- **Nhập dữ liệu → Mẫu Project 1** tạo năm hồ sơ. Mở một hồ sơ trong **Hàng đợi** để kiểm tra mức gốc và mã bằng chứng.
- **Lịch sử** cho phép so sánh hai đợt dùng cùng dữ liệu đầu vào.
