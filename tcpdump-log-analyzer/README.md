# Tcpdump Log Analyzer

Công cụ phân tích log tcpdump bằng Java thuần, chia thành các lớp parser, model, analyzer và report.

## Chạy trên Windows

    run.bat "D:\captures\tcpdump.log" --json "D:\reports\analysis.json"

## Chạy trên Linux/macOS

    ./run.sh ./captures/tcpdump.log --json ./reports/analysis.json

Nếu không truyền file đầu vào, ứng dụng dùng tcpdump_traffic_sample.log trong thư mục hiện hành.

## Các loại kết quả

- Protocol hierarchy: Frames, Ethernet (khi log có Ethernet header), IPv4, IPv6, TCP, UDP, ICMP và ARP.
- Packet details: timestamp, giao thức mạng/giao vận, source/destination, port, TCP flags, DNS/HTTP metadata và kích thước gói có trong log.
- Host conversations: Address A, Address B, tổng packets/bytes, Stream ID nội bộ, packets/bytes A → B và B → A.
- Security alerts: SYN Flood, ICMP Flood, Port Scan, DNS Tunneling, Brute Force, DDoS, MAC Flooding và dấu hiệu MITM/ARP spoofing, kèm toàn bộ evidence được tìm thấy.

Không có giới hạn Top N hay giới hạn số dòng đối với packet details, conversations, alerts và evidence. Byte chỉ được tính khi kích thước được ghi rõ trong log; thiếu dữ liệu sẽ hiển thị N/A, không tự suy đoán.

## Kiểm thử

Yêu cầu JDK 17 trở lên:

    ./test.sh

Test chạy thuần JDK, không cần Maven/Gradle.


## Cảnh báo Layer 2

- **MAC Flooding:** heuristic đếm MAC nguồn duy nhất quan sát được trong log. Mặc định cảnh báo từ 20 MAC khác nhau; cần capture có Ethernet header (tcpdump `-e`).
- **Possible MITM / ARP Spoofing:** cảnh báo khi cùng một IP được ARP Reply quảng bá bởi nhiều MAC khác nhau (mặc định từ 2 MAC; chỉnh bằng `--mitm-conflict-threshold N`).
- Đây là dấu hiệu cần điều tra, không phải kết luận chắc chắn đã xảy ra tấn công. Proxy ARP, gateway dự phòng hoặc thay đổi hạ tầng có thể tạo binding khác nhau.
- Log IP-only hoặc không có ARP Reply/Ethernet MAC không đủ bằng chứng; hệ thống không suy diễn MAC/MITM từ địa chỉ IP.

<!-- Layer 2 detector implementation included in feature branch. -->
