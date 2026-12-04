# Tcpdump Log Analyzer (Pure Java IDS)

Công cụ phân tích log `tcpdump` viết bằng Java thuần (không cần Maven/Gradle), hỗ trợ:
- Bóc tách chi tiết từng gói tin: Timestamp, Source/Destination (tự ánh xạ service port `.domain` -> `53`, `.http` -> `80`, `.ssh` -> `22`...), TCP Flags + giải nghĩa tiếng Việt, DNS Query, HTTP Method/Path/Version.
- Thống kê Top Source/Destination, Destination Ports, TCP Flags, DNS Queries.
- Bảng hội thoại hai chiều **Host Conversations** (`Address A`, `Address B`, `Packets`, `Stream ID`, `Packets A -> B`, `Packets B -> A`) chuẩn theo thứ tự IPv4.
- Phát hiện 5 kịch bản tấn công mạng: **SYN Flood**, **ICMP Flood**, **Port Scan**, **DNS Tunneling**, và **Brute Force**.
- Xuất báo cáo JSON (`security_analysis_report.json`).

## Cách chạy nhanh trên Windows Terminal (PowerShell / CMD)

```powershell
# Chạy với file log mẫu tự sinh:
.\run

# Hoặc chạy thẳng bằng Java 22+:
java src/com/netsec/tcpdump/TcpdumpAnalyzerApp.java

# Chạy với file log riêng:
.\run "D:\UTC\AnNinhMang\onthi\network_attack_sample.txt"
```
