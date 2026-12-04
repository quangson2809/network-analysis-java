package com.netsec.tcpdump.parser;

import com.netsec.tcpdump.model.Packet;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class TcpdumpLogParser {

    private static final Pattern LINE_HEADER_PATTERN = Pattern.compile(
        "^(?:(?<date>\\d{4}-\\d{2}-\\d{2})\\s+)?(?<time>\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)\\s+" +
        "(?<proto>IP6?|ARP|ICMP)\\s+(?<src>[^\\s>]+)\\s+>\\s+(?<dst>[^\\s:]+):\\s*(?<rest>.*)$"
    );

    private static final Pattern IPV4_ONLY_PATTERN =
        Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");

    private static final Pattern TCP_FLAGS_PATTERN =
        Pattern.compile("\\bFlags\\s+\\[([^\\]]+)\\]");

    private static final Pattern DNS_QUERY_PATTERN =
        Pattern.compile("\\b(?:A|AAAA|PTR|MX|TXT|CNAME|NS|SRV|SOA|ANY)\\?\\s+([^\\s(]+)");

    private static final Pattern HTTP_REQUEST_PATTERN =
        Pattern.compile("\\bHTTP:\\s*(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\\s+(\\S+)\\s+(HTTP/\\d+(?:\\.\\d+)?)");

    private static final DateTimeFormatter TIME_FORMATTER = new DateTimeFormatterBuilder()
        .appendPattern("HH:mm:ss")
        .optionalStart()
        .appendFraction(ChronoField.NANO_OF_SECOND, 1, 9, true)
        .optionalEnd()
        .toFormatter();

    private static final Map<String, Integer> SERVICE_PORTS = Map.ofEntries(
        Map.entry("ftp-data", 20),
        Map.entry("ftp", 21),
        Map.entry("ssh", 22),
        Map.entry("telnet", 23),
        Map.entry("smtp", 25),
        Map.entry("domain", 53),
        Map.entry("bootps", 67),
        Map.entry("bootpc", 68),
        Map.entry("http", 80),
        Map.entry("pop3", 110),
        Map.entry("ntp", 123),
        Map.entry("imap", 143),
        Map.entry("snmp", 161),
        Map.entry("ldap", 389),
        Map.entry("https", 443),
        Map.entry("microsoft-ds", 445),
        Map.entry("smb", 445),
        Map.entry("mysql", 3306),
        Map.entry("ms-wbt-server", 3389),
        Map.entry("rdp", 3389),
        Map.entry("postgresql", 5432),
        Map.entry("mdns", 5353),
        Map.entry("http-alt", 8080)
    );

    public ParseResult parseFile(Path filePath, LocalDate defaultDate) throws IOException {
        List<String> lines = Files.readAllLines(filePath, StandardCharsets.UTF_8);
        return parseLines(lines, defaultDate);
    }

    public ParseResult parseLines(List<String> lines, LocalDate defaultDate) {
        List<Packet> packets = new ArrayList<>();
        List<Integer> ignoredLineNumbers = new ArrayList<>();

        for (int i = 0; i < lines.size(); i++) {
            String rawLine = lines.get(i);
            if (rawLine == null || rawLine.trim().isEmpty()) {
                continue;
            }
            Packet packet = parseLine(rawLine.trim(), i + 1, defaultDate);
            if (packet != null) {
                packets.add(packet);
            } else {
                ignoredLineNumbers.add(i + 1);
            }
        }
        return new ParseResult(packets, ignoredLineNumbers);
    }

    public Packet parseLine(String line, int lineNumber, LocalDate defaultDate) {
        Matcher headerMatcher = LINE_HEADER_PATTERN.matcher(line);
        if (!headerMatcher.matches()) {
            return null;
        }

        String dateStr = headerMatcher.group("date");
        String timeStr = headerMatcher.group("time");
        String proto = headerMatcher.group("proto");
        String srcRaw = headerMatcher.group("src");
        String dstRaw = headerMatcher.group("dst");
        String rest = headerMatcher.group("rest");

        LocalDate date = (dateStr != null) ? LocalDate.parse(dateStr) : defaultDate;
        LocalTime time = LocalTime.parse(timeStr, TIME_FORMATTER);
        LocalDateTime timestamp = LocalDateTime.of(date, time);

        HostPort src = splitHostAndPort(srcRaw);
        HostPort dst = splitHostAndPort(dstRaw);

        String flags = null;
        String flagMeaning = null;
        Matcher flagMatcher = TCP_FLAGS_PATTERN.matcher(rest);
        if (flagMatcher.find()) {
            flags = flagMatcher.group(1);
            flagMeaning = describeTcpFlags(flags);
        }

        String dnsQuery = null;
        Matcher dnsMatcher = DNS_QUERY_PATTERN.matcher(rest);
        if (dnsMatcher.find()) {
            dnsQuery = dnsMatcher.group(1).replaceAll("\\.+$", "");
        }

        String httpMethod = null;
        String httpPath = null;
        String httpVersion = null;
        Matcher httpMatcher = HTTP_REQUEST_PATTERN.matcher(rest);
        if (httpMatcher.find()) {
            httpMethod = httpMatcher.group(1);
            httpPath = httpMatcher.group(2);
            httpVersion = httpMatcher.group(3);
        }

        return new Packet(
            lineNumber,
            timestamp,
            timeStr,
            proto,
            src.host,
            src.port,
            dst.host,
            dst.port,
            flags,
            flagMeaning,
            dnsQuery,
            httpMethod,
            httpPath,
            httpVersion,
            line
        );
    }

    private HostPort splitHostAndPort(String endpoint) {
        if (IPV4_ONLY_PATTERN.matcher(endpoint).matches()) {
            return new HostPort(endpoint, null);
        }

        int lastDot = endpoint.lastIndexOf('.');
        if (lastDot <= 0 || lastDot == endpoint.length() - 1) {
            return new HostPort(endpoint, null);
        }

        String hostPart = endpoint.substring(0, lastDot);
        String portPart = endpoint.substring(lastDot + 1);

        if (portPart.matches("\\d+")) {
            return new HostPort(hostPart, Integer.parseInt(portPart));
        }

        Integer mappedPort = SERVICE_PORTS.get(portPart.toLowerCase(Locale.ROOT));
        if (mappedPort != null) {
            return new HostPort(hostPart, mappedPort);
        }

        return new HostPort(endpoint, null);
    }

    public static String describeTcpFlags(String flags) {
        if (flags == null || flags.isEmpty()) {
            return null;
        }
        return switch (flags) {
            case "S" -> "Yêu cầu bắt đầu kết nối TCP";
            case "S." -> "SYN/ACK";
            case "." -> "ACK (Xác nhận gói tin)";
            case "P." -> "PSH/ACK (Truyền dữ liệu HTTP/TCP)";
            case "P" -> "PSH (Đẩy dữ liệu)";
            case "F." -> "FIN/ACK (Yêu cầu đóng kết nối)";
            case "F" -> "FIN (Đóng kết nối)";
            case "R" -> "RST (Ngắt/Từ chối kết nối)";
            case "R." -> "RST/ACK (Ngắt/Từ chối kết nối)";
            default -> {
                List<String> parts = new ArrayList<>();
                for (char c : flags.toCharArray()) {
                    switch (c) {
                        case 'S' -> parts.add("SYN");
                        case '.' -> parts.add("ACK");
                        case 'P' -> parts.add("PSH");
                        case 'F' -> parts.add("FIN");
                        case 'R' -> parts.add("RST");
                        case 'U' -> parts.add("URG");
                        case 'E' -> parts.add("ECE");
                        case 'W' -> parts.add("CWR");
                        default -> parts.add(String.valueOf(c));
                    }
                }
                yield String.join("/", parts);
            }
        };
    }

    private record HostPort(String host, Integer port) {}

    public static class ParseResult {
        private final List<Packet> packets;
        private final List<Integer> ignoredLineNumbers;

        public ParseResult(List<Packet> packets, List<Integer> ignoredLineNumbers) {
            this.packets = packets;
            this.ignoredLineNumbers = ignoredLineNumbers;
        }

        public List<Packet> getPackets() { return packets; }
        public List<Integer> getIgnoredLineNumbers() { return ignoredLineNumbers; }
    }
}
