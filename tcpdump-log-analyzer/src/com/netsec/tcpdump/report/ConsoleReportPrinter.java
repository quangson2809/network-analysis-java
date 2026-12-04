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

    private static final int MAX_DETAILED_PACKETS = 20;
    private static int MAX_DETAILED_ALERTS = 20;

    public void print(AnalysisConfig config, TrafficStatistics stats, List<Alert> alerts, List<Packet> packets) {
        System.out.println("=================================================================");
        System.out.println("             BÁO CÁO PHÂN TÍCH LOG TCPDUMP (JAVA IDS)            ");
        System.out.println("=================================================================");
        System.out.println("File đầu vào        : " + config.getInputFile());
        System.out.println("Packet hợp lệ       : " + stats.getParsedPackets());
        System.out.println("Dòng không nhận dạng: " + stats.getIgnoredNonEmptyLines()
            + (stats.getIgnoredLineNumbers().isEmpty() ? "" : " " + stats.getIgnoredLineNumbers()));
        System.out.println("Khoảng thời gian    : " + stats.getTimeStart() + "  -->  " + stats.getTimeEnd());

        printPacketDetails(packets);
        printTopSection("TOP SOURCE HOSTS", stats.getTopSources());
        printTopSection("TOP DESTINATION HOSTS", stats.getTopDestinations());
        printTopSection("DESTINATION PORTS", stats.getDestinationPorts());
        printTopSection("TCP FLAGS", stats.getTcpFlags());
        printTopSection("DNS QUERIES", stats.getDnsQueries());
        printConversationsTable(stats.getConversations());

        System.out.println("\n-----------------------------------------------------------------");
        System.out.println("CẢNH BÁO BẢO MẬT (" + alerts.size() + " cảnh báo)");
        System.out.println("-----------------------------------------------------------------");

        if (alerts.isEmpty()) {
            System.out.println("Không có cảnh báo vượt ngưỡng (lưu ý: không đồng nghĩa hệ thống an toàn 100%).");
        } else {

            if(MAX_DETAILED_ALERTS > alerts.size()){
                MAX_DETAILED_ALERTS = alerts.size();
            }
            for (int i = 0; i < MAX_DETAILED_ALERTS ; i++) {
                Alert alert = alerts.get(i);
                System.out.printf("%d. [%s] %s - %s%n",
                    i + 1, alert.getSeverity(), alert.getCategory(), alert.getTitle());
                System.out.println("   Mô tả      : " + alert.getDescription());
                System.out.println("   Bằng chứng :");
                for (String ev : alert.getEvidence()) {
                    System.out.println("     - " + ev);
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
        if (packets == null || packets.isEmpty()) {
            return;
        }
        int limit = Math.min(packets.size(), MAX_DETAILED_PACKETS);
        System.out.println("\n[CHI TIẾT PHÂN TÍCH GÓI TIN (" + limit + "/" + packets.size() + " gói)]");
        for (int i = 0; i < limit; i++) {
            Packet p = packets.get(i);
            System.out.println("-----------------------------------------------------------------");
            System.out.println("Gói #" + (i + 1) + " (Dòng " + p.getLineNumber() + "): " + p.getRawLine());
            System.out.printf("  %-18s : %s%n", "Timestamp", p.getRawTimestamp());
            System.out.printf("  %-18s : %s (host: %s, port: %s)%n",
                "Source", p.getFormattedSource(), p.getSrcHost(),
                p.getSrcPort() != null ? p.getSrcPort() : "N/A");
            System.out.printf("  %-18s : %s (host: %s, port: %s)%n",
                "Destination", p.getFormattedDestination(), p.getDstHost(),
                p.getDstPort() != null ? p.getDstPort() : "N/A");

            if (p.getFlags() != null) {
                System.out.printf("  %-18s : %s%n", "TCP flags", p.getFlags());
                System.out.printf("  %-18s : %s%n", "Ý nghĩa", p.getTcpFlagMeaning());
            }
            if (p.getDnsQuery() != null) {
                System.out.printf("  %-18s : %s%n", "DNS query", p.getDnsQuery());
            }
            if (p.getHttpMethod() != null) {
                System.out.printf("  %-18s : %s%n", "HTTP method", p.getHttpMethod());
                System.out.printf("  %-18s : %s%n", "HTTP path", p.getHttpPath());
                System.out.printf("  %-18s : %s%n", "HTTP version", p.getHttpVersion());
            }
        }
    }

    private void printConversationsTable(List<HostConversation> conversations) {
        System.out.println("\n[HOST CONVERSATIONS (ADDRESS A <-> ADDRESS B)]");
        if (conversations.isEmpty()) {
            System.out.println("  (Không có dữ liệu)");
            return;
        }

        int colA = "Address A".length();
        int colB = "Address B".length();
        for (HostConversation c : conversations) {
            colA = Math.max(colA, c.getAddressA().length());
            colB = Math.max(colB, c.getAddressB().length());
        }

        String border = String.format(
            "+-%s-+-%s-+------------+-----------+----------------+----------------+",
            "-".repeat(colA), "-".repeat(colB)
        );
        String rowFormat = "| %-" + colA + "s | %-" + colB + "s | %10s | %9d | %14s | %14s |%n";

        System.out.println(border);
        System.out.printf("| %-" + colA + "s | %-" + colB + "s | %10s | %9s | %14s | %14s |%n",
            "Address A", "Address B", "Packets", "Stream ID", "Packets A -> B", "Packets B -> A");
        System.out.println(border);

        int count = 0;
        for (HostConversation c : conversations) {
            if (count++ >= 20) {
                break;
            }

            System.out.printf(
                rowFormat,
                c.getAddressA(),
                c.getAddressB(),
                String.format(Locale.US, "%,d", c.getTotalPackets()),
                c.getStreamId(),
                String.format(Locale.US, "%,d", c.getPacketsAToB()),
                String.format(Locale.US, "%,d", c.getPacketsBToA())
            );
        }
        System.out.println(border);
    }

    private <K> void printTopSection(String title, Map<K, Long> data) {
        System.out.println("\n[" + title + "]");
        if (data.isEmpty()) {
            System.out.println("  (Không có dữ liệu)");
            return;
        }
        final int[] count = {0};
        data.forEach((k, v) -> {
            if (count[0]++ < 10) {
                System.out.printf("  %-30s : %,d%n", k, v);
            }
            System.out.printf("  %-28s : %d%n", k, v);

        });
    }
}
