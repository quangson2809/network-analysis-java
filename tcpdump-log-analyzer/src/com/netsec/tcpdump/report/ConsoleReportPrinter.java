package com.netsec.tcpdump.report;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.AnalysisConfig;
import com.netsec.tcpdump.model.HostConversation;
import com.netsec.tcpdump.model.Packet;
import com.netsec.tcpdump.model.TrafficStatistics;

import java.util.List;
import java.util.Locale;
import java.util.Map;

public class ConsoleReportPrinter {
    public void print(AnalysisConfig config, TrafficStatistics stats,
                      List<Alert> alerts, List<Packet> packets) {
        System.out.println("=================================================================");
        System.out.println("             BÁO CÁO PHÂN TÍCH LOG TCPDUMP (JAVA IDS)            ");
        System.out.println("=================================================================");
        System.out.println("File đầu vào        : " + config.getInputFile());
        System.out.println("Packet hợp lệ       : " + stats.getParsedPackets());
        System.out.println("Dòng không nhận dạng: " + stats.getIgnoredNonEmptyLines()
            + (stats.getIgnoredLineNumbers().isEmpty() ? "" : " " + stats.getIgnoredLineNumbers()));
        System.out.println("Khoảng thời gian    : " + stats.getTimeStart() + "  -->  " + stats.getTimeEnd());

        printTopSection("PROTOCOL HIERARCHY", stats.getProtocolCounts());
        printPacketDetails(packets);
        printTopSection("SOURCE HOSTS", stats.getTopSources());
        printTopSection("DESTINATION HOSTS", stats.getTopDestinations());
        printTopSection("DESTINATION PORTS", stats.getDestinationPorts());
        printTopSection("TCP FLAGS", stats.getTcpFlags());
        printTopSection("DNS QUERIES", stats.getDnsQueries());
        printConversationsTable(stats.getConversations());

        System.out.println("\n-----------------------------------------------------------------");
        System.out.println("CẢNH BÁO BẢO MẬT (" + alerts.size() + " cảnh báo)");
        System.out.println("-----------------------------------------------------------------");
        if (alerts.isEmpty()) {
            System.out.println("Không có cảnh báo vượt ngưỡng (không đồng nghĩa hệ thống an toàn 100%).");
        } else {
            for (int index = 0; index < alerts.size(); index++) {
                Alert alert = alerts.get(index);
                System.out.printf("%d. [%s] %s - %s%n",
                    index + 1, alert.getSeverity(), alert.getCategory(), alert.getTitle());
                System.out.println("   Mô tả      : " + alert.getDescription());
                System.out.println("   Bằng chứng :");
                for (String evidence : alert.getEvidence()) {
                    System.out.println("     - " + evidence);
                }
                System.out.println("   Khuyến nghị: " + alert.getRecommendation());
            }
        }
        System.out.println("=================================================================");
        System.out.println("Đã xuất báo cáo JSON tại: " + config.getOutputJsonFile().toAbsolutePath());
    }

    public void print(AnalysisConfig config, TrafficStatistics stats, List<Alert> alerts) {
        print(config, stats, alerts, List.of());
    }

    private void printPacketDetails(List<Packet> packets) {
        System.out.println("\n[CHI TIẾT PHÂN TÍCH GÓI TIN (" + packets.size() + " gói)]");
        if (packets.isEmpty()) {
            System.out.println("  (Không có gói tin hợp lệ)");
            return;
        }

        for (int index = 0; index < packets.size(); index++) {
            Packet packet = packets.get(index);
            System.out.println("-----------------------------------------------------------------");
            System.out.println("Gói #" + (index + 1) + " (Dòng " + packet.getLineNumber() + "): " + packet.getRawLine());
            printField("Timestamp", packet.getRawTimestamp());
            printField("Network protocol", packet.getProtocol());
            printField("Transport protocol", packet.getTransportProtocol());
            printField("Source", packet.getFormattedSource());
            printField("Destination", packet.getFormattedDestination());
            printField("Packet bytes (tcpdump)", packet.getPacketBytes() == null
                ? "N/A (không có trong log)" : formatNumber(packet.getPacketBytes()));
            if (packet.getFlags() != null) {
                printField("TCP flags", packet.getFlags());
                printField("Ý nghĩa", packet.getTcpFlagMeaning());
            }
            if (packet.getDnsQuery() != null) printField("DNS query", packet.getDnsQuery());
            if (packet.getHttpMethod() != null) {
                printField("HTTP method", packet.getHttpMethod());
                printField("HTTP path", packet.getHttpPath());
                printField("HTTP version", packet.getHttpVersion());
            }
        }
    }

    private void printField(String label, String value) {
        System.out.printf("  %-22s : %s%n", label, value == null ? "N/A" : value);
    }

    private void printConversationsTable(List<HostConversation> conversations) {
        System.out.println("\n[HOST CONVERSATIONS (ADDRESS A <-> ADDRESS B)]");
        if (conversations.isEmpty()) {
            System.out.println("  (Không có dữ liệu)");
            return;
        }

        int widthA = "Address A".length();
        int widthB = "Address B".length();
        for (HostConversation conversation : conversations) {
            widthA = Math.max(widthA, conversation.getAddressA().length());
            widthB = Math.max(widthB, conversation.getAddressB().length());
        }

        String border = "+-" + "-".repeat(widthA) + "-+-" + "-".repeat(widthB)
            + "-+----------+------------+-----------+----------------+------------+"
            + "----------------+------------+";
        String rowFormat = "| %-" + widthA + "s | %-" + widthB
            + "s | %8s | %10s | %9s | %14s | %10s | %14s | %10s |%n";

        System.out.println(border);
        System.out.printf(rowFormat, "Address A", "Address B", "Packets", "Bytes", "Stream ID",
            "Packets A -> B", "Bytes A -> B", "Packets B -> A", "Bytes B -> A");
        System.out.println(border);

        for (HostConversation conversation : conversations) {
            System.out.printf(rowFormat, conversation.getAddressA(), conversation.getAddressB(),
                formatNumber(conversation.getTotalPackets()), formatBytes(conversation.getTotalBytes()),
                Integer.toString(conversation.getStreamId()),
                formatNumber(conversation.getPacketsAToB()), formatBytes(conversation.getBytesAToB()),
                formatNumber(conversation.getPacketsBToA()), formatBytes(conversation.getBytesBToA()));
        }
        System.out.println(border);
        System.out.println("Ghi chú: Bytes lấy từ kích thước được tcpdump ghi rõ; N/A nghĩa là log không cung cấp đủ dữ liệu cho chiều đó.");
    }

    private String formatBytes(Long value) {
        return value == null ? "N/A" : formatNumber(value);
    }

    private String formatNumber(long value) {
        return String.format(Locale.US, "%,d", value);
    }

    private <K> void printTopSection(String title, Map<K, Long> data) {
        System.out.println("\n[" + title + "]");
        if (data.isEmpty()) {
            System.out.println("  (Không có dữ liệu)");
            return;
        }
        for (Map.Entry<K, Long> entry : data.entrySet()) {
            System.out.printf("  %-30s : %s%n", entry.getKey(), formatNumber(entry.getValue()));
        }
    }
}
