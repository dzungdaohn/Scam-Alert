# ScamAlert AI — Mô tả Use Case

## Tên Agent
**ScamAlert AI** — Trợ lý phát hiện lừa đảo thông minh

## Tên team & Track
[Điền tên team] | [Điền track dự thi]

## Vấn đề

Lừa đảo trực tuyến tại Việt Nam đang bùng phát với tốc độ đáng báo động — từ tin nhắn giả mạo ngân hàng, cuộc gọi giả công an, đến link phishing và chiêu trò đầu tư "lợi nhuận khủng". Nạn nhân phổ biến nhất là người lớn tuổi, không quen với công nghệ, và không có công cụ để tự kiểm tra thông tin nghi ngờ trước khi hành động.

## Giải pháp

ScamAlert AI là một AI Agent cho phép người dùng gửi vào bất kỳ nội dung nào đáng ngờ — tin nhắn văn bản, đường link, số điện thoại, số tài khoản ngân hàng, hoặc ảnh chụp màn hình — và nhận lại kết quả phân tích ngay lập tức bằng tiếng Việt đơn giản.

Agent hoạt động theo kiến trúc agentic loop: tự động trích xuất các thực thể nghi ngờ từ nội dung, gọi các công cụ kiểm tra (VirusTotal, Google Safe Browsing, checkscam.vn, URLScan.io), tìm kiếm cảnh báo cộng đồng trên web, rồi tổng hợp thành báo cáo gồm điểm rủi ro 0–100, danh sách dấu hiệu cảnh báo cụ thể, và hướng dẫn hành động rõ ràng.

## Đối tượng sử dụng

Người thân và gia đình — đặc biệt người lớn tuổi — không cần hiểu về công nghệ. Giao diện chỉ có một hành động: paste nội dung hoặc chụp ảnh, nhấn kiểm tra, đọc kết quả.

## Điểm khác biệt

- Hỗ trợ **4 loại đầu vào**: văn bản, URL, số điện thoại/tài khoản, ảnh chụp màn hình
- Kiểm tra **đa nguồn** song song thay vì chỉ dựa vào một model AI
- Kết quả **tiếng Việt thuần**, có khuyến nghị hành động cụ thể ("Đừng chuyển tiền", "Gọi hotline 1800 1218")
- Dễ mở rộng thành tính năng **cảnh báo trước khi xác nhận giao dịch** trong ứng dụng thanh toán

## Công nghệ

VNG AI Platform (MaaS) · FastAPI · Python · VirusTotal API · Google Safe Browsing · checkscam.vn
