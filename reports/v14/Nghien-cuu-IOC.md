# Năm nghiên cứu tình huống từ 150 IOC

Dấu Vết v1.4 · Dữ liệu tra cứu ngày 19/12/2026 · Ngưỡng gốc 50/100

Mỗi mã Dxxx trỏ đến một dòng trong [bảng điểm](../v13/online150.csv). Các số liệu chi tiết được đối chiếu với [bằng chứng đã lược bỏ định danh](evidence.json). Nhãn tham chiếu phục vụ đánh giá sau khi chấm điểm. Một chỉ dấu xuất hiện trong danh sách chưa xác nhận máy người dùng bị xâm nhập.

## 01 · Tệp bị 43 công cụ cảnh báo

**Câu hỏi điều tra**  
D035 có đủ cơ sở để chuyển điều tra hay đã đủ để xác nhận sự cố?

**Dữ liệu**  
Mã MD5 của D035 trùng tệp trong [hồ sơ M-002](../v13/M-002.html). VirusTotal phân tích lúc 04:00:57 UTC ngày 19/12. Tệp Win32 EXE có dung lượng 7.793.234 byte và nhãn tổng hợp `trojan.vulndriver/abminer`.

| Kết quả VirusTotal | Số công cụ |
|---|---:|
| Độc hại | 43 |
| Nghi vấn | 0 |
| Không phát hiện | 21 |
| Lỗi phân tích | 5 |
| Không hỗ trợ loại tệp | 4 |

**Giả thuyết và đối chiếu**  
AhnLab-V3 ghi nhận CoinMiner/Win.Generic.R808350 và ALYac ghi Trojan.Agent.CoinMiner. Antiy-AVL dùng RiskWare/Win64.Agent. Nhiều công cụ cùng cảnh báo, nhưng tên họ mã độc chưa thống nhất. 21 kết quả không phát hiện và 9 lượt không có kết luận không thể gộp thành 30 phiếu xác nhận an toàn.

**Kết luận và giới hạn**  
VirusTotal đóng góp 60 điểm. ThreatFox không có bản ghi liên hệ qua mã băm. Một nguồn trực tiếp đủ để xếp ưu tiên cao theo quy tắc, chưa có bằng chứng về việc tệp xuất hiện hay thực thi trên máy nào.

**Hành động đề xuất**  
Tra cứu SHA-256 trong EDR. Chỉ chuyển sang xác minh phạm vi ảnh hưởng khi có thiết bị khớp. Thu thập đường dẫn, thời điểm ghi tệp, chữ ký số, tiến trình cha và tiến trình con. Không tải mẫu về để kiểm tra.

## 02 · Vì sao địa chỉ thuộc nhóm GitHub bị cảnh báo?

**Câu hỏi điều tra**  
Có nên chặn toàn bộ địa chỉ D120 khi hai nguồn đưa tổng điểm lên 70?

**Dữ liệu**  
D120 thuộc nhóm đối chiếu GitHub Meta. VirusTotal có 1 đánh giá độc hại, 1 nghi vấn, 55 lành tính và 35 không phát hiện. AbuseIPDB ghi 29 báo cáo từ 19 người trong cửa sổ 30 ngày, điểm lạm dụng 88/100 và loại sử dụng Content Delivery Network.

**Giả thuyết và đối chiếu**  
VirusTotal đóng góp 20 điểm, AbuseIPDB thêm 50 điểm. Hai nguồn đo các tín hiệu khác nhau. Một dịch vụ hợp lệ có thể dùng hạ tầng chung với hoạt động bị báo cáo. Cũng có thể phiên bản dữ liệu tham chiếu và báo cáo uy tín mô tả hai thời điểm khác nhau.

**Kết luận và giới hạn**  
D120 là FP duy nhất ở ngưỡng 50 theo nhãn tham chiếu. GitHub Meta cho biết nguồn hạ tầng. Không có tên miền đích, yêu cầu truy cập hoặc tiến trình để kết luận phiên cụ thể là hợp lệ hay độc hại.

**Hành động đề xuất**  
Đối chiếu DNS, nhật ký proxy, thời gian và tiến trình máy trạm. Nếu đích và thao tác đúng nghiệp vụ, ghi lý do đóng cảnh báo cho phiên đó. Nếu có tải tệp đáng ngờ, chuyển sang kiểm tra mã băm của tệp. Tránh chặn hoặc miễn kiểm tra toàn bộ IP chỉ dựa trên điểm.

## 03 · 18 mã băm không có báo cáo

**Câu hỏi điều tra**  
Giảm ngưỡng có giải quyết được nhóm bỏ sót lớn nhất không?

**Dữ liệu**  
Trong 29 FN ở ngưỡng 50, có 18 mã băm mang nhãn rủi ro từ danh sách Bitdefender. VirusTotal trả trạng thái không tìm thấy, ThreatFox cũng không trả liên hệ. Hai nguồn đã phản hồi. Không có lỗi kết nối trong 36 lượt của nhóm này.

| Loại | Số lượng | Mã đối chiếu |
|---|---:|---|
| MD5 | 8 | D052, D065, D070, D083, D097, D100, D101, D150 |
| SHA-256 | 10 | D042, D058, D087, D133, D143, D146, D194, D240, D244, D248 |

**Giả thuyết và đối chiếu**  
Các nguồn có thể khác nhau về tập mẫu, quan hệ được lập chỉ mục và thời gian lưu. Kết quả hiện tại chưa chỉ ra nguyên nhân cụ thể. Nhóm này chiếm 18/29, tương đương 62,1% số FN. Hai mã băm có thể cùng mô tả một tệp nên số IOC không đồng nghĩa số tệp riêng biệt.

**Kết luận và giới hạn**  
Cả 18 IOC đều chưa có điểm. Hạ ngưỡng không đưa chúng vào nhóm cảnh báo. Kể cả thu được toàn bộ mẫu có điểm, mức bao phủ tối đa của cách so ngưỡng trên bộ này là 57/75, tức 76%.

**Hành động đề xuất**  
Tạo hàng đợi cần bổ sung bằng chứng cho mã băm chưa có kết quả. Ưu tiên các mẫu trùng dữ liệu thiết bị. Kiểm tra dấu thời gian, loại mã băm và nguồn độc lập. Tránh dùng lại chính danh sách gán nhãn làm bằng chứng chấm điểm cho cùng phép đo.

## 04 · Ba URL chỉ thiếu 5 điểm

**Câu hỏi điều tra**  
Vì sao ba URL có nhiều cảnh báo từ công cụ vẫn nằm dưới ngưỡng?

**Dữ liệu**

| Mã | Độc hại | Nghi vấn | Lành tính | Không phát hiện | Điểm |
|---|---:|---:|---:|---:|---:|
| D060 | 5 | 1 | 52 | 35 | 45 |
| D076 | 6 | 0 | 54 | 33 | 45 |
| D084 | 4 | 0 | 56 | 33 | 45 |

**Giả thuyết và đối chiếu**  
Ba mẫu đều mang nhãn OpenPhish. Quy tắc VirusTotal xếp từ 3 đến 9 đánh giá độc hại vào cùng mức 45 điểm. Khi đã có đánh giá độc hại, đánh giá nghi vấn không cộng thêm. ThreatFox không khớp URL trực tiếp. Các nhận định trái chiều khiến việc xác minh ngữ cảnh truy cập đặc biệt quan trọng.

**Kết luận và giới hạn**  
Ở ngưỡng 50, phát hiện 12/15 URL rủi ro. Ở ngưỡng 45, phát hiện 15/15 trong bộ này. Chưa có dữ liệu người dùng đã nhấp, tải tệp hay gửi thông tin. Các địa chỉ gốc được lược bỏ.

**Hành động đề xuất**  
Ưu tiên rà soát thư và proxy trong nhóm sát ngưỡng. Liên kết người nhận với lượt truy cập thành công, tệp tải xuống và cảnh báo thiết bị. Dừng ở mức ghi nhận rủi ro nếu chưa có bằng chứng người dùng tương tác.

## 05 · Chọn ngưỡng cho hàng đợi điều tra

**Câu hỏi điều tra**  
Nếu đội trực có thể xử lý thêm một số cảnh báo, nên thử ngưỡng nào trước?

**Dữ liệu**  
Giữ nguyên 150 IOC và mọi điểm nguồn. Với ngưỡng t, chỉ IOC có điểm từ t trở lên mới tạo cảnh báo. 49 mẫu chưa có điểm được tính là không cảnh báo. TP và FP lần lượt là số cảnh báo đúng và nhầm theo nhãn. FN là số mẫu rủi ro bị bỏ sót.

| Ngưỡng | Cảnh báo | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 30 | 56 | 53 | 3 | 22 | 94,6% | 70,7% | 80,9% |
| 45 | 51 | 50 | 1 | 25 | 98,0% | 66,7% | 79,4% |
| 50 | 47 | 46 | 1 | 29 | 97,9% | 61,3% | 75,4% |
| 60 | 46 | 45 | 1 | 30 | 97,8% | 60,0% | 74,4% |

**Giả thuyết và đối chiếu**  
So với 50, ngưỡng 45 thêm bốn cảnh báo đúng gồm D009 và ba URL của nghiên cứu 04. D009 là IPv4 có 4 kết quả độc hại và 3 nghi vấn, còn báo cáo AbuseIPDB quá hạn. Từ 45 xuống 30, hàng đợi tăng thêm năm hồ sơ, trong đó D147 và D185 là hai FP mới.

**Kết luận và giới hạn**  
Ngưỡng 30 có F1 tốt nhất trong bốn mức trên, nhưng tăng số lần rà soát nhầm. Ngưỡng 45 là ứng viên nếu ưu tiên giữ số FP thấp trên bộ này. Việc vừa chọn vừa đánh giá ngưỡng trên một tập cân bằng dễ đánh giá quá cao hiệu quả thực tế.

**Hành động đề xuất**  
Giữ ngưỡng chính thức ở 50. Theo dõi nhóm 45–49 riêng trên dữ liệu mới, tách theo thời gian và loại bản trùng. Đo số FP, số ca phát hiện thêm và thời gian xử lý trước khi thay đổi quy tắc.
