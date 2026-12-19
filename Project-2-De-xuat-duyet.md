# Project 2 — Tự động bổ sung thông tin cho cảnh báo SOC

**Tài liệu nghiệp vụ ban đầu · Automated Threat Intelligence & Alert Enrichment**

Mục tiêu của MVP là giúp chuyên viên SOC quyết định **cảnh báo nào cần xem trước, vì sao và còn thiếu bằng chứng gì**. Với mỗi chỉ dấu cần xác minh (IOC), chuyên viên xem được nguồn, thời điểm, mức độ liên quan và lý do chấm điểm. Người trực tiếp điều tra quyết định bước xử lý tiếp theo.

Hồ sơ gồm bản nghiệp vụ này, [kiến trúc và thiết kế tra cứu](docs/01-Kien-truc.md) và [thiết kế SQLite cùng hợp đồng dữ liệu](docs/02-Du-lieu.md). Các ngưỡng và chỉ tiêu dưới đây thuộc thiết kế ban đầu. Xem [phân tích v1.4](docs/v14.md).

## 1. Các quyết định cần duyệt

| Quyết định | Phương án đề xuất | Hệ quả cần chấp nhận |
|---|---|---|
| Phạm vi | Một chuyên viên sử dụng trên máy cá nhân, Python, SQLite và Streamlit. Ba nguồn tra cứu, năm loại IOC. | Chạy tuần tự trên máy RAM 8 GB. Chưa phục vụ nhiều người đồng thời. |
| Kết nối ngoài | Mặc định chạy ngoại tuyến bằng dữ liệu mô phỏng. Khi tra cứu thật, người dùng duyệt danh sách được phép gửi theo từng đợt. | Demo không cần khóa API. Lô bị chặn hoặc chưa được duyệt có thể không có điểm. |
| Nguồn thứ ba | Chọn ThreatFox bên cạnh VirusTotal và AbuseIPDB. | Phù hợp cả tên miền, URL và thông tin liên quan đến mã băm. URLhaus dành cho giai đoạn chuyên sâu về URL phân phối mã độc. |
| Ưu tiên | Giữ nguyên mức cảnh báo của Project 1. Điểm IOC từ 0 đến 100 chỉ có thể nâng thứ tự ưu tiên. | Mất kết nối, chưa có bằng chứng hoặc thiếu IOC đều không hạ mức cảnh báo gốc. |
| Dữ liệu | Lưu tối đa 30 ngày trên máy. Tách bản xuất nội bộ và bản đã làm sạch cho portfolio. | Khi hết thời hạn, cần nhập lại nguồn nếu muốn điều tra lại. Các tệp đã xuất do người dùng quản lý. |

## 2. Vấn đề thực tế của Project 1

Đã đối chiếu [hợp đồng alerts 1.0](config/alerts.schema.json), [dữ liệu mẫu](data/samples/alerts.json) và cách trích xuất của [Project 1](https://github.com/Cuong-VnC/windows-threat-hunting). Mẫu gồm 5 cảnh báo tổng hợp, 3 lần xuất hiện IOC và 3 cảnh báo không có IOC. Mọi cảnh báo đều phải đi qua Project 2, kể cả trường hợp không phát sinh lượt tra cứu.

| Tình huống trong mẫu | Cách Project 2 cần xử lý | Kết quả người điều tra nhận được |
|---|---|---|
| Xóa nhật ký bảo mật, mức High, không có IOC | Giữ mức High, mã cảnh báo và mã bằng chứng. | Hiển thị “Không có IOC”. Đề nghị kiểm tra tài khoản và thời điểm xóa log. |
| Tác vụ được lập lịch có cả URL và tên miền của cùng định danh XML | Giữ cả hai liên kết. Gắn cờ “Có thể là định danh XML” cho đúng mẫu đã biết, chưa suy ra kết nối mạng. | Xem lại bằng chứng nguồn. Không nhân đôi điểm và không tự cho phép toàn bộ tên miền. |
| Cảnh báo PowerShell mức High có địa chỉ 198.51.100.10 | Tôn trọng nhãn non_public và kiểm tra lại dải địa chỉ dành cho tài liệu. | Không gửi ra ngoài. Hiện lý do và giữ High. |
| Hai cảnh báo Medium còn lại không có IOC | Bảo toàn bối cảnh tài khoản và cấu hình trong nguồn cục bộ. | Vẫn xuất hiện trong danh sách điều tra và khi bàn giao. |

**Tiêu chí với chính tệp mẫu** là nhập 5, xuất 5, giữ đủ liên kết bằng chứng và phát sinh 0 yêu cầu mạng. Mẫu này dùng kiểm tra tích hợp. Bộ 30 IOC riêng dùng để đánh giá các nguồn và quy tắc tính điểm.

## 3. Quy trình làm việc của chuyên viên

| Bước | Thao tác | Kết quả và điều kiện chuyển bước |
|---|---|---|
| 1. Nhập | Chọn alerts.json hoặc dán danh sách IOC, mỗi dòng một giá trị. | Xem phiên bản, số cảnh báo, số IOC hợp lệ, trùng, bị giới hạn và lỗi. Lỗi có vị trí để sửa. |
| 2. Xem trước | Chọn ngoại tuyến hoặc chọn nguồn trực tuyến. | Thấy giá trị đã che, lý do giữ nội bộ, số yêu cầu dự kiến sau cache và hạn mức. Chưa gọi dịch vụ ngoài. |
| 3. Xác nhận | Duyệt từng tập IOC đủ điều kiện và nguồn sẽ nhận chúng. | Từ chối vẫn cho phép phân tích cục bộ. Thay đổi tập gửi làm mất hiệu lực xác nhận cũ. |
| 4. Phân tích | Bắt đầu đợt xử lý, xem tiến độ hoặc dừng. | Lưu từng kết quả hoàn chỉnh. Một nguồn lỗi không làm mất các nguồn khác. |
| 5. Điều tra | Lọc theo mức gốc, ưu tiên, nguồn lỗi hoặc thiếu dữ liệu. Mở một cảnh báo. | Xem bảng IOC, bằng chứng nguồn, thời điểm, điểm thành phần, mức tin cậy và việc nên kiểm tra tiếp. |
| 6. Kết luận | Đánh dấu cần xem thêm, chuyển điều tra hoặc giải thích cảnh báo lành tính. | Lưu lịch sử quyết định kèm lý do. Giữ nguyên dữ liệu Project 1, không tác động máy đích. |
| 7. Bàn giao | Xuất JSON nội bộ cho Project 3 hoặc CSV đã làm sạch. | Xem trước phạm vi, số dòng và cảnh báo dữ liệu nhạy cảm. Xuất theo toàn bộ đợt hoặc bộ lọc được chọn rõ. |

### Màn hình MVP

- **Nhập và kiểm tra** hiển thị nguồn dữ liệu, trạng thái ngoại tuyến, thống kê chất lượng và danh sách dự kiến gửi. Nút tra cứu thật chỉ khả dụng khi đã duyệt và có khóa phù hợp.
- **Hàng đợi điều tra** đặt mức ưu tiên, mức gốc, tên quy tắc, số IOC, điểm, trạng thái dữ liệu và thời gian trên một dòng. Mặc định ưu tiên cao trước, sau đó thời điểm cảnh báo mới nhất. Có bộ lọc riêng cho Unknown.
- **Chi tiết cảnh báo** mở từ hàng đợi. Hiện mã bằng chứng, IOC, kết quả từng nguồn, lý do chấm điểm và ghi chú. Địa chỉ khả nghi chỉ hiển thị dạng văn bản đã vô hiệu hóa liên kết.
- **Lịch sử và xuất** cho phép xem lại kết quả tại thời điểm chạy, phân biệt mô phỏng với dữ liệu thật, so sánh hai đợt và xóa dữ liệu cục bộ.

## 4. Quy tắc ưu tiên đề xuất

Điểm biểu thị sức nặng của tín hiệu bất lợi. Điểm 80 không có nghĩa là xác suất độc hại 80%. Các ngưỡng sau cần hiệu chỉnh bằng bộ mẫu có nhãn. Mỗi nguồn chỉ đóng góp một lần cho một IOC.

| Nguồn | Tín hiệu dùng tính điểm | Điểm đề xuất |
|---|---|---|
| VirusTotal | Số máy quét đánh dấu malicious trong báo cáo gần nhất. Không cộng thêm theo tổng số máy quét. | 1–2 cho 20 điểm, 3–9 cho 45 điểm, từ 10 cho 60 điểm. Chỉ có suspicious cho 10 điểm. |
| AbuseIPDB | Điểm lạm dụng của IP trong cửa sổ 30 ngày. | 1–24 cho 10 điểm, 25–74 cho 30 điểm, 75–100 cho 50 điểm. |
| ThreatFox | Trùng chính xác tên miền hoặc URL. Mã băm liên quan tới một IOC là bằng chứng gián tiếp. | Trùng trực tiếp cho 55 điểm. Liên quan qua mã băm cho 20 điểm. Không cộng cả hai. |

Chỉ dùng bằng chứng còn hạn, đúng chế độ và có trường dữ liệu đủ để diễn giải. Mỗi IOC nhận tổng điểm, tối đa 100. Cảnh báo lấy **điểm cao nhất** của các IOC có điểm. Không cộng dồn theo số dòng, số lần xuất hiện, URL và tên miền. Giữ lại mọi lý do thành phần để người điều tra xem.

- **Unknown** có điểm rỗng khi không có IOC chấm được, chỉ có kết quả không tìm thấy hoặc thiếu dữ liệu. Nếu một nguồn có báo cáo hợp lệ với chỉ số đo được bằng 0, có thể ghi 0 kèm “Chưa thấy tín hiệu bất lợi”. Cả hai đều không bảo đảm an toàn.
- **0–24** giữ mức gốc. **25–49** nâng tối thiểu lên Medium. **50–74** nâng tối thiểu lên High. **75–100** nâng lên Critical nếu có ít nhất hai nguồn có tín hiệu trực tiếp bất lợi, nếu chưa đủ thì chỉ nâng tới High. Luôn lấy mức cao hơn giữa mức gốc và đề xuất.
- **Độ tin cậy** ghi “Chưa đủ” khi không có điểm, “Thấp” khi chỉ có liên hệ gián tiếp, “Vừa” khi có một nguồn trực tiếp và “Cao” khi có ít nhất hai nguồn trực tiếp cùng báo nguy trên cùng IOC. Nếu thiếu nguồn cần thiết, dữ liệu cũ hoặc tín hiệu trái chiều, hạ một bậc, tối thiểu Thấp, ghi rõ lý do. Hai nguồn có thể dùng chung dữ liệu.
- **Ví dụ giả định** với một cảnh báo Medium, VirusTotal có 4 máy quét báo độc và AbuseIPDB trả 80 cho cùng IP. Tổng 45 + 50 = 95, đề xuất Critical. Nếu AbuseIPDB nguồn không sẵn sàng thì còn 45, giữ Medium và báo thiếu nguồn. Nếu cả hai không có dữ liệu, hiển thị Unknown và vẫn giữ Medium.

## 5. Nghiệm thu trước khi đưa vào portfolio

| Phép thử | Điều kiện đạt |
|---|---|
| Tích hợp Project 1 | Mẫu 5 cảnh báo đạt tiêu chí ở mục 2. Tệp sai phiên bản hoặc sai cấu trúc không ghi dở dang. Nhập lại tệp không tạo cảnh báo trùng. |
| Bộ 30 dòng IOC | 20 dòng hợp lệ khác nhau, 4 mỗi loại, thêm 4 dòng trùng sau chuẩn hóa, 3 dòng sai và 3 dòng nhạy cảm hoặc nội bộ. Tổng 30. Mở rộng lên 100 sau MVP. |
| Nguồn và lưu đệm | Có mô phỏng cho đủ 3 nguồn. Mỗi nguồn thử đủ trường hợp có dữ liệu, không có dữ liệu, lỗi, nguồn không sẵn sàng và không áp dụng. Chạy lại khi cache còn hạn không tăng số yêu cầu. |
| Quyền riêng tư | Đếm yêu cầu bằng bộ ghi giả lập. Ngoại tuyến, dữ liệu mẫu và IOC bị giữ nội bộ đều có 0 lần gửi. Dữ liệu nhạy cảm không xuất hiện trong log, CSV hay tệp công khai. |
| Chấm điểm | Bao phủ ranh giới 24/25, 49/50, 74/75, giới hạn 100, điểm rỗng, tín hiệu trái chiều và trùng IOC. Không cảnh báo nào bị hạ so với mức gốc. |
| Lỗi và phục hồi | Mất mạng, đóng ứng dụng giữa chừng, lỗi khóa và nguồn không sẵn sàng đều hiển thị đúng. Chạy tiếp giữ kết quả đã ghi và không lặp yêu cầu đã hoàn thành. |
| Tính tương thích | JSON phục hồi đủ mã cảnh báo và bằng chứng. Khi nhập CSV theo hướng dẫn với cột mã dạng văn bản, tiếng Việt và số 0 đầu chuỗi phải được giữ nguyên. Dữ liệu đầu vào không được kích hoạt công thức. |

**Benchmark đề xuất.** Dùng cùng bộ 30 dòng và cùng ảnh chụp dữ liệu nguồn cho thao tác thủ công và tự động. Đo từ lúc nhận dữ liệu tới khi có bảng kết quả đã kiểm tra. Chạy ít nhất 3 lượt mỗi cách, tách cache trống và cache có sẵn. Ghi trung vị thời gian, số yêu cầu, tỷ lệ trúng cache, số kết quả đúng trên tổng mẫu và số lần phải can thiệp. Đo API thật thành nhóm riêng khi có đủ điều kiện. Không gộp thời gian mô phỏng với thời gian mạng.

## 6. Kế hoạch sau phê duyệt

| Mốc trong roadmap | Sản phẩm cần xem | Điều kiện qua mốc |
|---|---|---|
| Tuần 5 | Nhập Project 1, nhận dạng và lọc dữ liệu, bộ 30 dòng, kiểm thử đơn vị. | Chạy cục bộ, truy ngược từng IOC tới cảnh báo, không gửi dữ liệu ra ngoài. |
| Tuần 6 | Ba nguồn, SQLite, giới hạn truy vấn và xử lý lỗi. | Demo offline lặp lại được. Ghi riêng nguồn đã xác thực trực tuyến và nguồn mới thử mô phỏng. |
| Tuần 7 | Chấm điểm, giao diện, xuất dữ liệu, benchmark và kịch bản demo. | Có kết quả đo thật, README, dữ liệu sạch, báo cáo giới hạn và bản xuất kiểm chứng được. |

FastAPI, Telegram, triển khai VPS, giám sát thời gian thực, mô hình AI và phản ứng tự động nằm ngoài MVP. Project 3 tiếp nhận kết quả sau khi thống nhất hợp đồng dữ liệu. Chỉ bắt đầu triển khai khi chủ dự án duyệt phạm vi và các lựa chọn ở mục 1.
