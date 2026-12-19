# Điều tra 3 sự kiện Windows trên cùng máy

Dấu Vết v1.4 · windows-threat-hunting · 12/01/2026 · Giờ UTC

## Nhận định ban đầu

Đây là dữ liệu huấn luyện của dự án windows-threat-hunting. Các sự kiện đã chọn xuất hiện trong 4 giây, cùng máy, cùng SID và cùng mã phiên đăng nhập. Mối liên hệ về thời gian đủ để rà soát chung. Dữ liệu chưa xác nhận chuỗi tấn công hay thiệt hại.

Giữ mức ưu tiên của quy tắc gốc. Không có IOC đủ điều kiện tra cứu bên ngoài trong các log đã chọn. Phân tích dựa trên sự kiện Windows và mã bằng chứng.

## Trình tự sự kiện

| UTC | Event ID | Bản ghi | Sự kiện | Ưu tiên |
|---|---:|---:|---|---|
| 09:00:01 | 1102 | 1 | Xóa nhật ký Security | Cao |
| 09:00:02 | 4698 | 2 | Tạo tác vụ ẩn | Trung bình |
| 09:00:05 | 4104 | 5 | PowerShell có nhắc đến LSASS | Cao |

## 1102 · Xóa nhật ký Security

Security · Microsoft-Windows-Eventlog  
Bằng chứng `ev-575eb0926f47b286b4c75938` · Cảnh báo `al-f0ee9aefe459a39c6cf32bdb`  
MITRE ATT&CK · [T1685.005 · Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)

**Quan sát**  
Security ghi nhận thao tác xóa nhật ký và có thông tin chủ thể. Khoảng trống trong log có thể làm mất ngữ cảnh trước sự kiện.

**Giả thuyết**  
Thao tác bảo trì đã được duyệt hoặc hành động che giấu hoạt động trước đó. Chưa có phiếu thay đổi để phân biệt.

**Bằng chứng cần bổ sung**  
Đối chiếu chủ thể và phiên đăng nhập với lịch bảo trì. Tìm bản sao log đã chuyển về máy chủ tập trung trước thời điểm xóa.

**Đề xuất xử lý**  
Chuyển điều tra nếu chủ thể không được phép hoặc không có thay đổi tương ứng. Giữ bản sao log tập trung.

## 4698 · Tạo tác vụ ẩn

Security · Microsoft-Windows-Security-Auditing  
Bằng chứng `ev-e6c5c37a7d865c77840a36a0` · Cảnh báo `al-f3d99c19e408807f5db142c6`  
MITRE ATT&CK · [T1053.005 · Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)

**Quan sát**  
XML trong bản ghi tạo tác vụ có cờ Hidden, định danh S-1-5-18 và tham chiếu tasklist. Hai chuỗi lấy từ XML được giữ nội bộ.

**Giả thuyết**  
Tác vụ kiểm kê có thể do quản trị viên tạo. Cũng cần kiểm tra khả năng có tác vụ ngoài quy trình. Bản ghi tạo tác vụ chưa chứng minh tác vụ đã chạy.

**Bằng chứng cần bổ sung**  
Đối chiếu chủ sở hữu tác vụ với danh mục vận hành. Kiểm tra lịch sử Task Scheduler và bản ghi tạo tiến trình tương ứng.

**Đề xuất xử lý**  
Kiểm tra trước khi thay đổi tác vụ. Nâng ưu tiên nếu thấy lần thực thi trái phép hoặc tài khoản tạo tác vụ bất thường.

## 4104 · PowerShell có nhắc đến LSASS

Microsoft-Windows-PowerShell/Operational · Microsoft-Windows-PowerShell  
Bằng chứng `ev-f6c52b94c07b6a886092b496` · Cảnh báo `al-c95f3bd4369201c0e1f8863c`  
MITRE ATT&CK · [T1059.001 · PowerShell](https://attack.mitre.org/techniques/T1059/001/)

**Quan sát**  
Script block chứa các từ MiniDump, LSASS và training. Địa chỉ trong sự kiện thuộc phạm vi nội bộ. Dữ liệu này chưa chứng minh có truy cập bộ nhớ hoặc trích xuất thông tin đăng nhập.

**Giả thuyết**  
Có thể là nội dung huấn luyện. Cần phân biệt văn bản trong script với hoạt động thực tế của tiến trình.

**Bằng chứng cần bổ sung**  
Đối chiếu lịch huấn luyện, tiến trình cha, nhật ký EDR về truy cập tiến trình và dấu vết tạo tệp cùng thời điểm.

**Đề xuất xử lý**  
Giữ mức cao để xác minh. Chỉ kết luận có truy cập nhạy cảm khi tìm được bằng chứng độc lập.

## Kết luận và giới hạn

Đối chiếu lịch thay đổi và chủ thể của phiên trước khi đóng hồ sơ. Nếu hoạt động vượt phạm vi được phê duyệt, chuyển nhóm điều tra kèm log tập trung, lịch sử tiến trình và mốc thời gian. Ánh xạ ATT&CK được giữ theo quy tắc của dự án windows-threat-hunting.

Nguồn đối chiếu gồm `portfolio-release-demo/events.json` của dự án windows-threat-hunting, `reports/project1.enriched_alerts.json` và `reports/v14/evidence.json`. Bản trích đã bỏ tên người dùng, máy và nội dung thô.
