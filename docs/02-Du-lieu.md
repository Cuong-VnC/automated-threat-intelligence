# Thiết kế SQLite và hợp đồng dữ liệu

[Hồ sơ duyệt](../Project-2-De-xuat-duyet.md)  /  [Kiến trúc](01-Kien-truc.md)

Tài liệu này mô tả mô hình logic ban đầu. [Lược đồ SQLite đang sử dụng](../config/schema.sql) cho phép truy vết kết luận của chuyên viên tới cảnh báo, chỉ dấu và bằng chứng theo thời điểm.

## Ghi chú điều tra v1.4

Bảng `case_notes` lưu đối tượng, quyết định, lý do tối đa 180 ký tự và thời gian UTC. Khóa đối tượng của IOC gồm đợt tra cứu và dấu vân tay. Khóa của log gồm mã cảnh báo và mã bằng chứng. Các lần lưu tạo dòng mới, giữ riêng lịch sử đánh giá của từng hồ sơ. Khi mở kết nối, ứng dụng dọn ghi chú quá 30 ngày.

Bảng `reviews` tiếp tục lưu kết luận trong hàng đợi theo lần chấm điểm. Báo cáo Markdown chỉ thêm quyết định gần nhất từ `case_notes` cho các log được chọn khi người dùng bật tùy chọn này.

## 1. Mô hình quan hệ

Một lần nhập có thể được đánh giá lại nhiều lần. Mỗi lần chạy giữ riêng chính sách, kết quả và lịch sử. Hai cảnh báo cùng nhắc một địa chỉ vẫn là hai cảnh báo. Trong một lần chạy, mỗi nguồn chỉ cần tra cứu địa chỉ đó một lần.

```mermaid
erDiagram
  imports ||--o{ alerts : contains
  imports ||--o{ runs : evaluated_by
  alerts ||--o{ occurrences : mentions
  indicators o|--o{ occurrences : identifies
  runs ||--o{ checks : plans
  indicators ||--o{ checks : queried_for
  providers ||--o{ checks : serves
  observations o|--o{ checks : supplies
  indicators ||--o{ observations : describes
  providers ||--o{ observations : produced_by
  runs ||--o{ ioc_scores : computes
  indicators ||--o{ ioc_scores : assessed
  runs ||--o{ alert_scores : ranks
  alerts ||--o{ alert_scores : assessed
  alert_scores ||--o{ reviews : reviewed
```

Bảng occurrences nối nhiều cảnh báo với nhiều IOC. Bảng checks nối một lần chạy với từng cặp IOC và nguồn. Bảng observations lưu bằng chứng bất biến, gồm cả kết quả có thể tái sử dụng. Thay đổi thời hạn cache không làm thay đổi điểm của lần chạy cũ.

## 2. Từ điển dữ liệu

Quy ước chung dùng khóa chính id dạng TEXT duy nhất, trừ các khóa ghép được ghi rõ. Các trường có hậu tố _id tham chiếu bảng tương ứng trừ mã do hệ thống nguồn cấp. Thời gian lưu UTC, giao diện hiển thị theo múi giờ người dùng. Dùng INTEGER cho điểm và cờ 0/1, TEXT có kiểm tra định dạng cho danh sách JSON nhỏ và mã trạng thái. Dấu “trống” nghĩa là cho phép NULL.

### A. Dữ liệu nhập

| Bảng | Trường chính ngoài id | Ràng buộc và mục đích |
|---|---|---|
| imports | origin, schema_version, source_run_id, content_digest, generated_at, imported_at, sources_json, dataset_class | origin là project1 hoặc manual. Duy nhất theo origin và content_digest trên dữ liệu đã làm sạch. Giữ metadata nguồn cần thiết, không sao lưu log thô. |
| alerts | import_id, source_alert_id, rule_id, rule_title, level, rule_status, event_time, event_id, host_ref, user_ref, evidence_ids_json, techniques_json, disposition, synthetic | Duy nhất theo import_id và source_alert_id. user_ref được trống. Các tham chiếu máy, người dùng là bí danh nội bộ. Mã bằng chứng giữ nguyên trong hồ sơ cục bộ. |
| occurrences | alert_id, position, candidate_type, indicator_id, source_scope, handling, reason, display_masked | Duy nhất theo alert_id và position. indicator_id trống nếu sai hoặc không được lưu giá trị. Giữ dòng trùng để truy vết. |
| indicators | kind, canonical_value, namespace, normalizer_version, created_at | Duy nhất theo namespace, kind, canonical_value và normalizer_version. Chỉ lưu giá trị đã qua kiểm soát. Không đồng nhất domain với URL hoặc MD5 với SHA-256. |

Với danh sách nhập tay, tạo một hồ sơ phân tích riêng cho mỗi dòng, có mã cục bộ ổn định theo đợt nhập và vị trí. Các trường chỉ có ở Project 1 để trống, gồm mức gốc và mã bằng chứng. Gắn nhãn manual rõ ràng. Không biến một truy vấn thủ công thành sự kiện Windows. Nếu cần ưu tiên, chỉ hiển thị mức gợi ý từ điểm IOC, không sinh mức gốc giả.

### B. Điều phối và nguồn

| Bảng | Trường chính ngoài id | Ràng buộc và mục đích |
|---|---|---|
| runs | import_id, mode, status, started_at, ended_at, policy_version, policy_snapshot, approved_at, approved_plan_digest, fixture_version | Một đợt chạy có cấu hình cố định, không chứa khóa. Chế độ fixture hoặc live. Mã xác nhận gắn với kế hoạch cụ thể. |
| providers | code, enabled | Mã nguồn và trạng thái hoạt động. Khóa truy cập được lưu riêng. |
| checks | run_id, indicator_id, provider_id, eligibility, job_state, reason, observation_id, cache_hit, attempt_count, requested_at, finished_at, retry_at | Duy nhất theo run_id, indicator_id và provider_id. observation_id trống cho công việc bị chặn, chưa xong hoặc không áp dụng. Ghi riêng lý do bỏ qua. |
| observations | indicator_id, provider_id, mode, profile_digest, result, relation_kind, observed_at, fetched_at, expires_at, evidence_json, error_code | Chỉ ghi thêm. result gồm matched, no_match hoặc unavailable. not_applicable được suy ra từ eligibility, không cần bản ghi nguồn giả. observed_at có thể trống. |
| attempts | check_id, sequence, started_at, finished_at, http_status, outcome, elapsed_ms | Duy nhất theo check_id và sequence. Ghi trước khi gửi để phục hồi và đếm cả lần thử thất bại. Không lưu địa chỉ yêu cầu thô. |

profile_digest đại diện cho tham số truy vấn, phiên bản kết nối, phạm vi tài khoản không bí mật và phiên bản mô phỏng nếu có. Kết quả dùng lại phải khớp IOC, nguồn, chế độ và cấu hình. Ràng buộc khóa ngoại ghép hoặc kiểm tra trong cùng giao dịch ngăn liên kết nhầm quan sát giữa hai IOC. Lần trúng cache có 0 attempts và vẫn trỏ đến bằng chứng ban đầu.

### C. Điểm và quyết định

| Bảng | Trường chính | Ràng buộc và mục đích |
|---|---|---|
| ioc_scores | run_id, indicator_id, score, confidence, coverage_ok, coverage_total, reasons_json, computed_at | Khóa ghép run_id và indicator_id. Mỗi lý do ghi mã check, mã quy tắc, số điểm, thời gian và cờ bằng chứng gián tiếp hoặc cũ. |
| alert_scores | id, run_id, alert_id, leading_indicator_id, score, confidence, suggested_priority, assessment_state, reasons_json | Duy nhất theo run_id và alert_id cùng lần nhập. IOC dẫn đầu phải xuất hiện trong cảnh báo. Giữ các trường hợp hòa điểm trong lý do. |
| reviews | id, alert_score_id, analyst_ref, decision, rationale, created_at | Chỉ ghi thêm. Quyết định mới thay thế về mặt hiển thị, giữ bản cũ để kiểm tra. Lý do bắt buộc khi đóng hoặc chuyển điều tra. |

Điểm phải là số nguyên 0–100 hoặc NULL. Thiếu dữ liệu đặt NULL, lưu lý do như no_ioc, restricted, unavailable hoặc no_evidence. Chỉ xét IOC đủ điều kiện của chính cảnh báo. Không dùng điểm từ lần chạy mới để thay đổi kết luận cũ. Nếu nhiều IOC bằng điểm, chọn độ tin cậy cao hơn, sau đó vị trí đầu tiên trong cảnh báo.

## 3. Tính nhất quán và vòng đời

1. **Nhập lại.** Tệp đã làm sạch có cùng định danh và nội dung trả về lần nhập cũ. Cùng run_id nguồn nhưng nội dung khác phải báo xung đột và yêu cầu chọn phiên bản nhập riêng. Không ghi đè. Với dòng đã che, không dùng chuỗi che để suy ra hai bí mật giống nhau. Không tái sử dụng một đợt thủ công chỉ dựa trên giá trị đã che.
2. **Giao dịch.** Bật kiểm tra khóa ngoại trên từng kết nối. Nhập metadata, cảnh báo và vị trí trong một giao dịch. Ghi trạng thái đang chạy trước khi gọi mạng. Ghi observation, liên kết check và kết thúc attempt trong một giao dịch ngắn sau phản hồi. Không có giao dịch đang mở trong lúc đợi API.
3. **Phục hồi.** Trạng thái đợt gồm draft, running, partial, complete, cancelled, failed. Chỉ complete khi mọi công việc đã kết thúc và điểm đã lưu. Nếu nguồn bắt buộc đang lỗi, kết thúc partial kèm lý do. Giữ nội bộ theo chính sách là kết quả hợp lệ. Đợt đã chốt không được viết lại, đánh giá lại tạo run mới.
4. **Hiệu năng.** Lập chỉ mục theo nguồn, IOC, chế độ, cấu hình và thời điểm lấy mới nhất cho cache. Thêm chỉ mục occurrences theo indicator_id, checks theo run_id và job_state, attempts theo started_at và check_id, alert_scores theo run_id và ưu tiên, reviews theo alert_score_id và thời gian. Giới hạn một tác vụ ghi, phân trang 25 bản ghi.
5. **Lưu giữ.** Dọn dữ liệu hết hạn sau 30 ngày khi mở ứng dụng hoặc theo yêu cầu xóa. Xóa lần chạy cùng các điểm, lịch sử, check và attempt phụ thuộc. Không xóa bằng chứng còn được lần chạy khác tham chiếu. Không dùng cache nếu việc dùng lại vượt hạn lưu dữ liệu gốc. Nếu cần xóa ngay một IOC được chia sẻ, hiển thị các đợt bị ảnh hưởng trước khi xác nhận. Xóa bản ghi không đảm bảo xóa vật lý khỏi ổ đĩa hoặc bản sao lưu.
6. **Bảo mật.** Đặt tệp SQLite và cấu hình trong thư mục riêng của tài khoản, loại khỏi kho mã. Không mặc định coi SQLite là kho mã hóa. Bí danh nhất quán trong từng bộ dữ liệu giúp Project 3 nhóm theo máy và người dùng. Không công khai bảng ánh xạ, dữ liệu thật hoặc phản hồi thô.

## 4. Giao diện dữ liệu giữa các dự án

### Tiếp nhận Project 1

Đọc schema_version, run_id, generated_at, sources và alerts. Kiểm tra đủ trường theo [schema alerts 1.0](../config/alerts.schema.json). Kiểm tra thêm mã cảnh báo không trùng trong một đợt và loại IOC phù hợp với giá trị. Lỗi cấu trúc từ chối cả tệp. Giá trị IOC không hợp lệ nhưng đúng cấu trúc thì giữ cảnh báo, đánh dấu lỗi tại trường và bỏ qua tra cứu.

### Bàn giao Project 3

Đề xuất hợp đồng riêng **enriched_alerts.json v1.0**. Schema Project 1 cấm trường ngoài định nghĩa nên không sửa tệp gốc. Đây là đề xuất đầu ra, chưa tuyên bố Project 3 đã tích hợp.

| Nhóm | Dữ liệu và yêu cầu |
|---|---|
| Thông tin đợt | schema_version riêng, source_schema_version, source_run_id, enrichment_run_id, generated_at, mode, policy_version, run_status và số lượng. |
| Cảnh báo | Giữ alert_id, rule_id, rule_title, level, rule_status, timestamp UTC, event_id, host_ref, user_ref có thể trống, evidence_ids, attack_techniques, disposition và synthetic. Bảo toàn thứ tự nhập bằng vị trí. |
| Đánh giá | score có thể trống, confidence, suggested_priority, assessment_state, lý do, tham chiếu IOC và kết luận của chuyên viên nếu có. Luôn phân biệt mức gốc với ưu tiên đề xuất. |
| Chỉ dấu và bằng chứng | Mỗi vị trí có loại, phạm vi, trạng thái kiểm soát, giá trị được phép hoặc đã che, mã IOC nếu có. Mỗi nguồn có trạng thái hoặc lý do chưa chạy, thời điểm quan sát, thời điểm lấy, cờ cache, mã bằng chứng và điểm đóng góp. |
| Liên kết | Nối sự kiện qua source_run_id và alert_id. Dùng enrichment_run_id để phân biệt lần đánh giá. Trường hợp nhập tay xuất riêng, không ghép với log Windows khi thiếu liên kết. |

**CSV cho chuyên viên.** Một dòng cho mỗi cặp cảnh báo và vị trí IOC. Cảnh báo không có IOC vẫn có một dòng trống ở cột IOC. Với mẫu 5 cảnh báo, dự kiến 6 dòng dữ liệu. Mỗi dòng giữ mã cảnh báo, mức gốc, ưu tiên, loại, giá trị đã che, điểm, trạng thái gọn theo nguồn và thời gian. Mã hóa UTF-8, xử lý trường chứa dấu phân tách, xuống dòng và ký tự mở đầu công thức. Hướng dẫn nhập cột định danh dưới dạng văn bản vì CSV không bắt buộc kiểu ô. Khi công khai chỉ dùng dữ liệu mô phỏng đã rà soát.

## 5. Tình huống kiểm tra thiết kế

| Tình huống | Dấu hiệu đạt |
|---|---|
| Hai cảnh báo dùng cùng IP công khai | Hai liên kết, một IOC, tối đa hai lần gọi phù hợp khi chưa có cache. Cả hai cảnh báo giữ nguyên bằng chứng riêng. |
| Chấm lại khi dữ liệu còn hạn | Hai run khác nhau trỏ cùng observation. Lần sau cache_hit được bật, không tạo attempt mạng. |
| Một nguồn lỗi, nguồn kia trả tín hiệu | Cảnh báo có điểm với độ phủ 1/2, lý do lỗi và độ tin cậy đã điều chỉnh. Chạy lại tạo lịch sử riêng. |
| Chuyển từ demo sang tra cứu thật | Không lấy lại bằng chứng mô phỏng. Cần dữ liệu đủ điều kiện và phê duyệt mới. |
| Dòng chứa bí mật hoặc địa chỉ nội bộ | Không có lượt gọi nào. Không thấy bí mật trong tệp dữ liệu, nhật ký, khóa cache hoặc bản xuất. |
| Đổi phiên bản chính sách | Lần cũ tái hiện được theo chính sách cũ. Lần mới có mã riêng và thể hiện chênh lệch lý do. |
