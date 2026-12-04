package com.netsec.tcpdump;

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
        testUncappedSecurityEvidence();
        System.out.println("PASS: all network-analysis tests");
    }

    private static void testCommandLineArguments() {
        AnalysisConfig config = AnalysisConfig.parseArgs(new String[] {
            "capture.log", "--json", "result.json", "--date", "2026-12-01",
            "--window", "15", "--ddos-threshold", "4", "--ddos-packet-threshold", "12"
        });
        equal(Path.of("capture.log"), config.getInputFile(), "input file must come from CLI");
        equal(Path.of("result.json"), config.getOutputJsonFile(), "output file argument");
        equal(15, config.getWindowSeconds(), "window argument");
        equal(4, config.getDdosThreshold(), "minimum distributed sources argument");
        equal(12, config.getDdosPacketThreshold(), "DDoS packet threshold argument");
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

    private static void testUncappedSecurityEvidence() {
        LocalDateTime start = LocalDateTime.of(2026, 12, 1, 12, 0);
        List<Packet> packets = new ArrayList<>();
        for (int index = 0; index < 8; index++) {
            LocalDateTime timestamp = start.plusSeconds(index);
            packets.add(new Packet(index + 1, timestamp, timestamp.toLocalTime().toString(),
                "IP", "203.0.113.10", 50000 + index, "198.51.100.10", 443,
                "S", "SYN", null, null, null, null, "TCP", 60L, "synthetic SYN packet"));
        }
        List<Alert> alerts = new SynFloodRule(30, 5).evaluate(packets);
        equal(1, alerts.size(), "SYN flood is detected");
        equal(9, alerts.get(0).getEvidence().size(), "all eight packets are included as evidence");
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
