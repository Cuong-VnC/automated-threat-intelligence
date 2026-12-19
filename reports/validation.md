# Kết quả chạy ngoại tuyến

| Đầu vào Project 1 | Cảnh báo | IOC | JSON | CSV |
|---|---:|---:|---:|---:|
| portfolio-release-demo | 5 | 3 | 5 | 6 |
| benign | 0 | 0 | 0 | 0 |
| case001 | 1 | 0 | 1 | 1 |
| case002 | 1 | 2 | 1 | 2 |
| case003 | 2 | 0 | 2 | 2 |
| case004 | 1 | 0 | 1 | 1 |
| case005 | 1 | 0 | 1 | 1 |

Bảo toàn mã cảnh báo, mã bằng chứng và mức gốc. Không gọi mạng. Bộ 30 dòng có 20 chỉ dấu riêng, 4 dòng trùng, 3 dòng sai và 3 dòng hạn chế. Cả 30 điểm khớp kỳ vọng của bộ mô phỏng. Không suy ra độ chính xác trên dữ liệu thực.

| Cache | Ba lần chạy (ms) | Trung vị (ms) | Lượt nguồn giả lập mỗi đợt | Trúng cache |
|---|---|---:|---:|---:|
| cold | [69.72, 58.77, 66.4] | 66.40 | 40 | 0/40 |
| warm | [20.61, 13.87, 19.81] | 19.81 | 0 | 40/40 |

Đo từ đọc nội dung đã nạp trong bộ nhớ tới kết xuất JSON và CSV, dùng SQLite trong bộ nhớ. Không gồm mở trình duyệt, tốc độ mạng hay ghi ra đĩa. Chưa đo thao tác người thật hoặc API thật.

## Đối chiếu tệp nguồn

- portfolio-release-demo — 09afcd41d4594e459aac30588a9d176d0709a56a59d7cbcd5659d4b349b26bc6
- benign — 4160a4af68a375f7d5ef62d7d74e8969e76bd9a3f7e11bc228651d92b003f5c6
- case001 — 42129dd0652e4bbd7212a77b25a225a3b8f666a1ee6416f9df77b45ca02cb105
- case002 — 130d201c8c6ad1e063854d4a6684ad0e5899b05590a6c4b6c1f3a78c90550794
- case003 — 51264bbeae816e3d14a1611b83e2661404b1c2cf3f68a47eec14813a63de03b5
- case004 — 0b50b47c1603ff47ff581b1d36c0d2bf6e284cec86f79fc513ee3d096d355d15
- case005 — 52975a092315087519598471ff997dd14b1305b62e24c314fa37440e54a82c99
