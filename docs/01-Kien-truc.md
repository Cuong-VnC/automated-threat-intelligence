# Kiến trúc xử lý cảnh báo và tra cứu IOC

[Hồ sơ duyệt](../Project-2-De-xuat-duyet.md)  /  [Dữ liệu và SQLite](02-Du-lieu.md)

Tài liệu mô tả kiến trúc ban đầu và các quy tắc tra cứu. Xem [phạm vi v1.4](v14.md) và [kết quả tra cứu v1.3](v13.md) để đối chiếu với triển khai.

## Luồng phân tích bổ sung trong v1.4

- `src/analysis14.py` ghép điểm đã lưu với các trường bằng chứng theo mã hồ sơ. Nhãn tham chiếu chỉ tham gia bước đánh giá. Thay đổi ngưỡng thử nghiệm không ghi vào chính sách chấm điểm.
- `src/investigate14.py` đối chiếu sự kiện Project 1 với mã bằng chứng, sắp xếp theo UTC và tạo báo cáo Markdown cho hai hoặc ba log đã chọn. Nhận định cụ thể của bài thực hành chỉ áp dụng khi dữ liệu mẫu khớp.
- `src/workbench14.py` hiển thị năm trang phân tích. `src/notes14.py` lưu quyết định vào SQLite và tách ghi chú khỏi dữ liệu tham chiếu.
- Các trang phân tích dùng tệp đóng gói và dữ liệu trên máy. Chế độ tra cứu Online hoạt động riêng, sau bước duyệt đầu vào.

## 1. Ranh giới hệ thống

Một ứng dụng Python, một giao diện Streamlit mở trên máy cá nhân và một cơ sở dữ liệu SQLite. Lớp nghiệp vụ độc lập với giao diện để có thể kiểm thử và tích hợp lại. Một tác vụ xử lý trong mỗi thời điểm. Chỉ thành phần kết nối nguồn có quyền gửi truy vấn ra Internet.

```mermaid
flowchart TD
  A["Project 1 · alerts.json"] --> C["Kiểm tra và chuẩn hóa"]
  B["Danh sách IOC thủ công"] --> C
  C --> D["Giữ liên kết bằng chứng · loại trùng công việc"]
  D --> E{"Chính sách dữ liệu"}
  E -->|Giữ nội bộ| K["Ghi lý do · không truyền dữ liệu"]
  E -->|Mô phỏng| F["Dữ liệu thử cục bộ"]
  E -->|Đủ điều kiện và đã duyệt| G{"Cache đúng hạn?"}
  G -->|Có| H["Dùng kết quả đã lưu"]
  G -->|Không| I["Giới hạn lượt gọi · bộ kết nối nguồn"]
  I --> J["VirusTotal · AbuseIPDB · ThreatFox"]
  J --> L["Chuẩn hóa bằng chứng"]
  H --> L
  F --> L
  K --> M["Đánh giá và lưu SQLite"]
  L --> M
  M --> N["Hàng đợi SOC · chi tiết · lịch sử"]
  N --> O["JSON nội bộ cho Project 3 · CSV đã làm sạch"]
```

Trên trình đọc không hỗ trợ sơ đồ, luồng chính đi từ nhập và kiểm tra dữ liệu tới xét quyền gửi, chọn nguồn, đánh giá bằng chứng và xuất kết quả. SQLite ghi trạng thái tại từng chặng. Giao diện chỉ đọc lại tiến độ, thao tác lọc và đổi trang không được gọi lại API.

| Thành phần | Trách nhiệm | Điều kiện bất biến |
|---|---|---|
| Nhập dữ liệu | Xác thực phiên bản, kiểu, liên kết và kích thước. Đề xuất tối đa 10 MiB hoặc 1.000 cảnh báo mỗi tệp, 100 dòng nhập tay. | Từ chối tệp vượt giới hạn trước xử lý. Tệp có mâu thuẫn định danh phải được sửa. |
| Chuẩn hóa | Xác định loại, dạng chuẩn, vị trí xuất hiện và cờ nhạy cảm. | Không truy cập URL, không phân giải tên và không mở tệp được nhắc trong log. |
| Kiểm soát gửi | Áp dụng quy tắc riêng tư trước mọi tra cứu, kể cả đọc cache dùng chung. | Bị hạn chế thắng mọi lựa chọn cho phép. Ngoại tuyến không có đường đi tới dịch vụ thật. |
| Điều phối | Lập kế hoạch cho từng cặp IOC và nguồn. Thực thi tuần tự, ghi tiến độ, hủy và tiếp tục. | Mỗi đợt gắn một phiên bản chính sách. Không giữ giao dịch SQLite trong lúc chờ mạng. |
| Kết nối nguồn | Chuyển một truy vấn hợp lệ thành bằng chứng có cấu trúc. | Chỉ tới máy chủ API cố định qua HTTPS, kiểm tra chứng chỉ, tắt chuyển hướng và chặn phản hồi quá lớn. |
| Quyết định và trình bày | Chấm điểm, đề xuất bước điều tra, hiển thị nguồn và lịch sử. | Không tự thay đổi tường lửa, tài khoản hoặc cấu hình thiết bị. Người điều tra có quyền ghi kết luận khác. |

## 2. Hợp đồng xử lý đầu vào

Tệp Project 1 phải theo schema 1.0. Chỉ lấy ứng viên từ trường iocs của cảnh báo. Không quét toàn bộ JSON để tìm thêm chuỗi đáng ngờ vì mã băm của tệp bằng chứng có ý nghĩa khác. Chuỗi nhập tay là một giá trị mỗi dòng. Nếu mơ hồ, yêu cầu chọn loại hoặc sửa dòng.

| Loại | Dạng chuẩn dùng đối chiếu | Điều kiện giữ nội bộ |
|---|---|---|
| ipv4 | Bốn octet thập phân hợp lệ, loại biểu diễn mơ hồ. Chưa nhận IPv6 trong MVP. | Dải riêng, loopback, link-local, tài liệu, multicast, dành riêng, không định tuyến toàn cầu hoặc nhãn non_public. |
| domain | Chuyển chữ thường, bỏ dấu chấm cuối, chuẩn hóa IDNA và kiểm tra từng nhãn. | Tên máy đơn, miền nội bộ, miền thử nghiệm, miền thuộc danh sách bảo mật hoặc chưa xác định có được chia sẻ. |
| url | Chỉ HTTP và HTTPS. Chuẩn hóa giao thức, host và cổng mặc định. Giữ nguyên phân biệt hoa thường, mã hóa và thứ tự của đường dẫn. | Có thông tin đăng nhập, query, fragment, định danh cá nhân, đường dẫn nhạy cảm, host nội bộ, cấu trúc nhập nhằng hoặc chưa đánh giá được. |
| md5, sha256 | Lần lượt 32 hoặc 64 ký tự hệ 16, chuyển chữ thường. | Tệp nội bộ, chưa được phép chia sẻ hoặc không rõ nguồn gốc. Không gửi tệp. Hai loại mã băm có định danh riêng. |

**Thứ tự kiểm soát.** Phân loại nguồn, kiểm tra từng giá trị, phát hiện dữ liệu hạn chế, sau đó mới tạo khóa tra cứu. Giá trị nhạy cảm chỉ ghi loại, vị trí, dạng đã che và lý do. Không tạo khóa cache từ bí mật. Không tự cắt token rồi coi URL mới là URL gốc. Không tự gửi host tách từ URL bị chặn. Nếu cùng một IOC có nhiều nhãn trong cùng đợt, áp dụng nhãn hạn chế nhất và lưu lại mâu thuẫn.

**Quyền gửi.** Nhãn public chỉ là thông tin đầu vào. Với unclassified và not_applicable cần xác nhận tính công khai trước khi lập danh sách gửi. Không cho phép vượt rào với non_public, dữ liệu mô phỏng hoặc bí mật. Nếu không thể xác minh, giữ nội bộ. Mỗi đợt trực tuyến lưu phạm vi đã duyệt cùng thời điểm và danh sách nguồn. Chỉ gửi giá trị IOC cần tra cứu. Tên máy, người dùng, mã bằng chứng và log gốc ở lại máy. Không truyền dữ liệu cá nhân sang nhà cung cấp.

## 3. Tra cứu bên ngoài

Ứng dụng hiển thị các IOC dự kiến gửi và nguồn nhận để người dùng kiểm tra trước khi xác nhận. Mỗi lần tra cứu chỉ đọc báo cáo sẵn có. Ứng dụng không gửi mẫu, không yêu cầu quét lại và không truy cập địa chỉ trong IOC.

Kết quả được kiểm tra trước khi ghi vào SQLite. Khóa truy cập nằm trong cấu hình cục bộ. Xem [quy tắc bảo vệ dữ liệu](../SECURITY.md) trước khi bật chế độ trực tuyến.

## 4. Trạng thái, cache và phục hồi

| Trạng thái nguồn | Ý nghĩa | Quyết định |
|---|---|---|
| matched | Có bản ghi hoặc chỉ số đúng đối tượng. Có thể là chỉ số 0 hợp lệ. | Lưu trường cần thiết, thời điểm quan sát, loại bằng chứng và điểm theo quy tắc. |
| no_match | Nguồn xác nhận không tìm thấy bản ghi. | Không suy ra an toàn. Lưu đệm ngắn. |
| unavailable | Thiếu khóa, mất mạng, lỗi quyền truy cập, phản hồi sai định dạng hoặc chưa xác minh được. | Lưu mã lý do, không tính điểm, không biến thành no_match. |
| not_applicable | Nguồn không hỗ trợ loại IOC. | Không gửi và không tính vào mẫu số nguồn áp dụng. |

Chính sách cấm gửi, thiếu phê duyệt và IOC sai định dạng là trạng thái xử lý cục bộ riêng. Chúng không giả lập câu trả lời của nguồn. Hiển thị số nguồn trả lời trên tổng nguồn áp dụng và cờ dữ liệu thiếu. Ví dụ một nguồn lỗi, một nguồn có kết quả thì độ phủ là 1/2.

**Cache đề xuất.** Tra cứu theo loại, giá trị chuẩn, nhà cung cấp, chế độ, phiên bản bộ kết nối, phạm vi dữ liệu và tham số như cửa sổ 30 ngày. IP, domain và URL có kết quả lưu 6 giờ, mã băm 24 giờ, no_match 1 giờ. Đọc cache không kéo dài hạn. Hết hạn chỉ xem lịch sử. Không dùng lại kết quả lỗi hoặc dữ liệu mô phỏng trong lần chạy thật. Tách thời điểm lấy dữ liệu và thời điểm nguồn quan sát. Tín hiệu có mốc quan sát quá 30 ngày chỉ dùng làm bối cảnh. Nếu thiếu mốc này, ghi rõ và hạ độ tin cậy một bậc.

**Khả năng phục hồi.** Ứng dụng lưu trạng thái từng truy vấn. Nếu tiến trình bị gián đoạn, người dùng có thể xem lại kết quả đã ghi trong Lịch sử và xác nhận các truy vấn chưa rõ trạng thái trước khi chạy tiếp.

**Vận hành.** Khóa ở cấu hình cục bộ ngoài kho mã. Không ghi khóa, giá trị bí mật, URL yêu cầu hoặc phản hồi thô vào log. Không bật theo dõi sử dụng hay tài nguyên giao diện từ xa trong chế độ offline. Giao diện chỉ mở trên máy cục bộ. Kiểm tra kết nối bằng bộ giả lập nguồn và đếm số lần gọi trước khi cho phép thử thật.
