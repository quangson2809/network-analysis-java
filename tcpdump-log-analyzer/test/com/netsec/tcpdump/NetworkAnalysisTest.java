package com.netsec.tcpdump;

import com.netsec.tcpdump.analyzer.BruteForceRule;
import com.netsec.tcpdump.analyzer.DdosRule;
import com.netsec.tcpdump.analyzer.DnsTunnelingRule;
import com.netsec.tcpdump.analyzer.IcmpFloodRule;
import com.netsec.tcpdump.analyzer.PortScanRule;
import com.netsec.tcpdump.analyzer.SynFloodRule;
import com.netsec.tcpdump.analyzer.TrafficStatisticsBuilder;
import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.AnalysisConfig;
import com.netsec.tcpdump.model.HostConversation;
import com.netsec.tcpdump.model.Packet;
import com.netsec.tcpdump.model.TrafficStatistics;
import com.netsec.tcpdump.parser.TcpdumpLogParser;
import com.netsec.tcpdump.report.ConsoleReportPrinter;
import com.netsec.tcpdump.report.JsonReportWriter;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public final class NetworkAnalysisTest {
    private NetworkAnalysisTest() {}

    public static void main(String[] args) throws Exception {
        testCommandLineArguments();
        testIpv4Ipv6EthernetAndTransportParsing();
        testConversationDirectionsAndBytes();
        testUncappedConsoleAndJsonReports();
        testEverySecurityRuleAndFullEvidence();
        testLayerTwoSecurityIndicators();
        System.out.println("PASS: all network-analysis tests");
    }

    private static void testCommandLineArguments() {
        AnalysisConfig config = AnalysisConfig.parseArgs(new String[] {
            "capture.log", "--json", "result.json", "--date", "2026-12-01",
            "--window", "15", "--ddos-threshold", "4", "--ddos-packet-threshold", "12", "--mac-flood-threshold", "25", "--mitm-conflict-threshold", "3"
        });
        equal(Path.of("capture.log"), config.getInputFile(), "input file must come from CLI");
        equal(Path.of("result.json"), config.getOutputJsonFile(), "output file argument");
        equal(15, config.getWindowSeconds(), "window argument");
        equal(4, config.getDdosThreshold(), "minimum distributed sources argument");
        equal(12, config.getDdosPacketThreshold(), "DDoS packet threshold argument");
        equal(25, config.getMacFloodThreshold(), "MAC flooding threshold argument");
        equal(3, config.getMitmConflictThreshold(), "MITM conflict threshold argument");
        expectFailure(() -> AnalysisConfig.parseArgs(new String[] {"--window"}), "missing option value");
        expectFailure(() -> AnalysisConfig.parseArgs(new String[] {"--unknown", "value"}), "unknown option");
    }

    private static void testIpv4Ipv6EthernetAndTransportParsing() {
        LocalDate date = LocalDate.of(2026, 12, 1);
        List<String> lines = List.of(
            "2026-12-01 10:00:00.100 IP 10.0.0.2.12345 > 10.0.0.10.443: Flags [S], seq 1, length 60",
            "2026-12-01 10:00:01.100 IP 10.0.0.10.443 > 10.0.0.2.12345: Flags [S.], seq 2, length 70",
            "2026-12-01 10:00:02.100 IP6 2001:db8::1.53000 > 2001:db8::2.domain: 123+ AAAA? example.org. (42)",
            "2026-12-01 10:00:03.100 IP 192.0.2.1 > 192.0.2.2: ICMP echo request, id 1, length 64",
            "2026-12-01 10:00:04.100 02:00:00:00:00:01 > 02:00:00:00:00:02, ethertype IPv4 (0x0800), length 60: IP 192.0.2.10.4444 > 192.0.2.11.443: Flags [S], length 40",
            "this line is not a tcpdump packet"
        );

        TcpdumpLogParser.ParseResult result = new TcpdumpLogParser().parseLines(lines, date);
        equal(5, result.getPackets().size(), "five valid packet lines");
        equal(List.of(6), result.getIgnoredLineNumbers(), "invalid line tracking");

        Packet first = result.getPackets().get(0);
        equal("10.0.0.2", first.getSrcHost(), "IPv4 source host");
        equal(Integer.valueOf(12345), first.getSrcPort(), "IPv4 source port");
        equal("TCP", first.getTransportProtocol(), "TCP detection from Flags");
        equal(Long.valueOf(60), first.getPacketBytes(), "tcpdump length parsing");

        Packet ipv6 = result.getPackets().get(2);
        equal("2001:db8::1", ipv6.getSrcHost(), "IPv6 source host");
        equal("2001:db8::2", ipv6.getDstHost(), "IPv6 destination host");
        equal(Integer.valueOf(53), ipv6.getDstPort(), "service-name port mapping");
        equal("UDP", ipv6.getTransportProtocol(), "DNS transport classification");

        Packet icmp = result.getPackets().get(3);
        equal("ICMP", icmp.getTransportProtocol(), "ICMP classification inside IPv4 payload");

        Packet ethernet = result.getPackets().get(4);
        equal(Long.valueOf(60), ethernet.getPacketBytes(), "Ethernet frame length takes precedence over IP length");
        TrafficStatistics stats = new TrafficStatisticsBuilder().build(result.getPackets(),
            result.getIgnoredLineNumbers());
        equal(1L, stats.getProtocolCounts().get("Ethernet"), "Ethernet frame detection");
    }

    private static void testConversationDirectionsAndBytes() {
        LocalDate date = LocalDate.of(2026, 12, 1);
        List<String> lines = List.of(
            "2026-12-01 10:00:00.100 IP 10.0.0.2.12345 > 10.0.0.10.443: Flags [S], length 60",
            "2026-12-01 10:00:01.100 IP 10.0.0.10.443 > 10.0.0.2.12345: Flags [S.], length 70"
        );
        List<Packet> packets = new TcpdumpLogParser().parseLines(lines, date).getPackets();
        TrafficStatistics stats = new TrafficStatisticsBuilder().build(packets, List.of());
        equal(2L, stats.getProtocolCounts().get("IPv4"), "IPv4 protocol count");
        equal(2L, stats.getProtocolCounts().get("TCP"), "TCP protocol count");
        equal(1, stats.getConversations().size(), "one host conversation");

        HostConversation conversation = stats.getConversations().get(0);
        equal("10.0.0.2", conversation.getAddressA(), "canonical Address A ordering");
        equal("10.0.0.10", conversation.getAddressB(), "canonical Address B ordering");
        equal(2L, conversation.getTotalPackets(), "bidirectional packet total");
        equal(1L, conversation.getPacketsAToB(), "A to B packet count");
        equal(1L, conversation.getPacketsBToA(), "B to A packet count");
        equal(Long.valueOf(60), conversation.getBytesAToB(), "A to B byte count");
        equal(Long.valueOf(70), conversation.getBytesBToA(), "B to A byte count");
        equal(Long.valueOf(130), conversation.getTotalBytes(), "conversation byte total");

        List<Packet> incomplete = List.of(
            packet(1, "10.0.0.2", "10.0.0.10", 443, "S", null, "TCP", 0, 60L),
            packet(2, "10.0.0.2", "10.0.0.10", 443, "S", null, "TCP", 1, null)
        );
        HostConversation incompleteConversation = new TrafficStatisticsBuilder()
            .build(incomplete, List.of()).getConversations().get(0);
        equal(null, incompleteConversation.getBytesAToB(),
            "byte totals are unknown when any packet size in the direction is missing");
    }

    private static void testUncappedConsoleAndJsonReports() throws Exception {
        LocalDate date = LocalDate.of(2026, 12, 1);
        List<String> lines = new ArrayList<>();
        List<Alert> alerts = new ArrayList<>();
        for (int index = 1; index <= 25; index++) {
            lines.add(String.format(
                "2026-12-01 11:00:%02d.000 IP 192.0.2.%d.1000 > 198.51.100.1.80: Flags [S], seq %d, length 60",
                index, index, index));
            alerts.add(new Alert("LOW", "Test", "Alert-" + index, "test alert",
                List.of("evidence-" + index), "no action"));
        }

        List<Packet> packets = new TcpdumpLogParser().parseLines(lines, date).getPackets();
        equal(25, packets.size(), "all generated packets parsed");
        TrafficStatistics stats = new TrafficStatisticsBuilder().build(packets, List.of());
        equal(25, stats.getTopSources().size(), "source ranking has no top-10 truncation");
        equal(25, stats.getConversations().size(), "conversation table has no 20-row truncation");

        AnalysisConfig config = new AnalysisConfig(Path.of("capture.log"),
            Path.of("analysis-report-test.json"), date, 60, 20, 15, 8, 20, 5, 6, 30);

        PrintStream originalOut = System.out;
        ByteArrayOutputStream consoleBytes = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(consoleBytes, true, StandardCharsets.UTF_8));
            new ConsoleReportPrinter().print(config, stats, alerts, packets);
        } finally {
            System.setOut(originalOut);
        }
        String console = consoleBytes.toString(StandardCharsets.UTF_8);
        check(console.contains("Gói #25"), "console prints the last packet");
        check(console.contains("192.0.2.25"), "console prints the last host conversation");
        check(console.contains("25. [LOW] Test - Alert-25"), "console prints the last alert");

        Path jsonFile = Files.createTempFile("network-analysis-", ".json");
        try {
            AnalysisConfig jsonConfig = new AnalysisConfig(Path.of("capture.log"), jsonFile,
                date, 60, 20, 15, 8, 20, 5, 6, 30);
            new JsonReportWriter().write(jsonConfig, stats, alerts, packets);
            String json = Files.readString(jsonFile, StandardCharsets.UTF_8);
            equal(25, occurrences(json, "\"line_number\""), "JSON contains every packet");
            equal(25, occurrences(json, "\"title\""), "JSON contains every alert");
            check(json.contains("192.0.2.25.1000"), "JSON retains the final raw packet");
            check(json.contains("\"bytes_a_to_b\": 60"), "JSON includes directional byte counts");
        } finally {
            Files.deleteIfExists(jsonFile);
        }
    }

    private static void testEverySecurityRuleAndFullEvidence() {
        LocalDateTime start = LocalDateTime.of(2026, 12, 1, 12, 0);

        List<Packet> synPackets = new ArrayList<>();
        for (int index = 0; index < 8; index++) {
            synPackets.add(packet(index + 1, "203.0.113.10", "198.51.100.10",
                443, "S", null, "TCP", index, 60L));
        }
        List<Alert> synAlerts = new SynFloodRule(30, 5).evaluate(synPackets);
        equal(1, synAlerts.size(), "SYN flood rule detects a burst");
        equal(9, synAlerts.get(0).getEvidence().size(), "SYN evidence includes every packet");

        List<Packet> icmpPackets = new ArrayList<>();
        for (int index = 0; index < 4; index++) {
            icmpPackets.add(packet(index + 1, "203.0.113.20", "198.51.100.20",
                null, null, null, "ICMP", index, 64L));
        }
        List<Alert> icmpAlerts = new IcmpFloodRule(30, 3).evaluate(icmpPackets);
        equal(1, icmpAlerts.size(), "ICMP flood rule detects a burst");
        equal(5, icmpAlerts.get(0).getEvidence().size(), "ICMP evidence includes every packet");

        List<Packet> scanPackets = new ArrayList<>();
        for (int index = 0; index < 8; index++) {
            scanPackets.add(packet(index + 1, "203.0.113.30", "198.51.100.30",
                1000 + index, "S", null, "TCP", index, 60L));
        }
        List<Alert> scanAlerts = new PortScanRule(30, 8).evaluate(scanPackets);
        equal(1, scanAlerts.size(), "port scan rule detects eight distinct ports");
        equal(10, scanAlerts.get(0).getEvidence().size(), "port scan evidence includes every packet");

        List<Packet> dnsPackets = new ArrayList<>();
        for (int index = 0; index < 4; index++) {
            dnsPackets.add(packet(index + 1, "203.0.113.40", "198.51.100.53",
                53, null, "query-" + index + ".example.org", "UDP", index, 60L));
        }
        List<Alert> dnsAlerts = new DnsTunnelingRule(30, 4).evaluate(dnsPackets);
        equal(1, dnsAlerts.size(), "DNS frequency rule detects a window burst");
        equal(7, dnsAlerts.get(0).getEvidence().size(), "DNS evidence includes every matching query");

        List<Packet> longDnsQuery = List.of(packet(1, "203.0.113.41", "198.51.100.53",
            53, null, "a".repeat(50) + ".example.org", "UDP", 0, 60L));
        equal(1, new DnsTunnelingRule(30, 100).evaluate(longDnsQuery).size(),
            "long DNS label is detected even below frequency threshold");

        List<Packet> bruteForcePackets = new ArrayList<>();
        for (int index = 0; index < 6; index++) {
            bruteForcePackets.add(packet(index + 1, "203.0.113.50", "198.51.100.22",
                22, "S", null, "TCP", index, 60L));
        }
        List<Alert> bruteForceAlerts = new BruteForceRule(30, 5).evaluate(bruteForcePackets);
        equal(1, bruteForceAlerts.size(), "brute-force rule detects repeated auth-port connections");
        equal(7, bruteForceAlerts.get(0).getEvidence().size(),
            "brute-force evidence includes every matching attempt");

        List<Packet> ddosPackets = new ArrayList<>();
        int line = 1;
        for (int source = 1; source <= 6; source++) {
            for (int attempt = 0; attempt < 5; attempt++) {
                ddosPackets.add(packet(line++, "192.0.2." + source, "198.51.100.100",
                    443, "S", null, "TCP", line, 60L));
            }
        }
        List<Alert> ddosAlerts = new DdosRule(60, 30, 6).evaluate(ddosPackets);
        equal(1, ddosAlerts.size(), "DDoS rule uses both packet and distinct-source thresholds");
        equal(32, ddosAlerts.get(0).getEvidence().size(),
            "DDoS evidence includes all packets and source IPs");
        check(ddosAlerts.get(0).getEvidence().get(1).contains("192.0.2.6"),
            "DDoS evidence includes the final source IP");
    }


    private static void testLayerTwoSecurityIndicators() {
        LocalDate date = LocalDate.of(2026, 12, 5);
        List<String> lines = new ArrayList<>();
        for (int i = 1; i <= 20; i++) {
            lines.add(String.format("2026-12-05 10:00:%02d.000 02:00:00:00:00:%02x > ff:ff:ff:ff:ff:ff, ethertype IPv4 (0x0800), length 60: IP 192.0.2.%d > 198.51.100.1: ICMP echo request, length 32", i, i, i));
        }
        List<Packet> packets = new TcpdumpLogParser().parseLines(lines, date).getPackets();
        equal(20, packets.size(), "Ethernet packets remain parseable for Layer 2 analysis");
        equal(1, new com.netsec.tcpdump.analyzer.MacFloodingRule(20).evaluate(packets).size(),
            "distinct Ethernet source MACs trigger MAC flooding heuristic");
        equal(0, new com.netsec.tcpdump.analyzer.MacFloodingRule(21).evaluate(packets).size(),
            "MAC flooding threshold is respected");

        List<String> arpLines = List.of(
            "2026-12-05 10:01:00.000 02:00:00:00:00:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: ARP, Reply 192.0.2.1 is-at 02:00:00:00:00:01",
            "2026-12-05 10:01:01.000 02:00:00:00:00:02 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: ARP, Reply 192.0.2.1 is-at 02:00:00:00:00:02"
        );
        List<Packet> arpPackets = new TcpdumpLogParser().parseLines(arpLines, date).getPackets();
        equal(2, arpPackets.size(), "ARP reply records are parsed");
        equal(1, new com.netsec.tcpdump.analyzer.MitmDetectionRule(2).evaluate(arpPackets).size(),
            "conflicting ARP IP-to-MAC bindings trigger possible MITM alert");
        equal(0, new com.netsec.tcpdump.analyzer.MitmDetectionRule(2).evaluate(packets).size(),
            "IP-only evidence does not create MITM alert");
    }

    private static Packet packet(int line, String source, String destination, Integer destinationPort,
                                 String flags, String dnsQuery, String transport,
                                 int secondsAfterStart, Long bytes) {
        LocalDateTime timestamp = LocalDateTime.of(2026, 12, 1, 12, 0).plusSeconds(secondsAfterStart);
        return new Packet(line, timestamp, timestamp.toLocalTime().toString(),
            "IP", source, 50000, destination, destinationPort,
            flags, flags == null ? null : "SYN", dnsQuery,
            null, null, null, transport, bytes, "synthetic packet line");
    }

    private static int occurrences(String input, String token) {
        return input.split(java.util.regex.Pattern.quote(token), -1).length - 1;
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void equal(Object expected, Object actual, String message) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(message + ": expected=" + expected + ", actual=" + actual);
        }
    }

    private static void expectFailure(Runnable action, String message) {
        try {
            action.run();
            throw new AssertionError("Expected failure: " + message);
        } catch (IllegalArgumentException expected) {
            // Expected validation failure.
        }
    }
}
