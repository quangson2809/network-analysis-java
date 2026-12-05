package com.netsec.tcpdump.parser;

import com.netsec.tcpdump.model.Packet;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.DateTimeException;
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
        "(?:(?<ethernet>.*?\\bethertype\\s+(?:IPv4|IPv6|ARP)[^:]*:\\s*))?" +
        "(?<proto>IP6?|ARP|ICMP6?)\\s+(?<src>[^\\s>]+)\\s+>\\s+(?<dst>[^\\s]+):\\s*(?<rest>.*)$"
    );
    private static final Pattern IPV4_ONLY_PATTERN = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
    private static final Pattern IPV6_ONLY_PATTERN = Pattern.compile("^[0-9a-fA-F:]+$");
    private static final Pattern TCP_FLAGS_PATTERN = Pattern.compile("\\bFlags\\s+\\[([^\\]]+)\\]");
    private static final Pattern DNS_QUERY_PATTERN =
        Pattern.compile("\\b(?:A|AAAA|PTR|MX|TXT|CNAME|NS|SRV|SOA|ANY)\\?\\s+([^\\s(]+)");
    private static final Pattern HTTP_REQUEST_PATTERN =
        Pattern.compile("\\bHTTP:\\s*(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\\s+(\\S+)\\s+(HTTP/\\d+(?:\\.\\d+)?)");
    private static final Pattern LENGTH_PATTERN =
        Pattern.compile("\\blength\\s+(\\d+)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern WIRE_BYTES_PATTERN =
        Pattern.compile("\\b(\\d+)\\s+bytes\\s+on\\s+wire\\b", Pattern.CASE_INSENSITIVE);

    private static final DateTimeFormatter TIME_FORMATTER = new DateTimeFormatterBuilder()
        .appendPattern("HH:mm:ss")
        .optionalStart()
        .appendFraction(ChronoField.NANO_OF_SECOND, 1, 9, true)
        .optionalEnd()
        .toFormatter();

    private static final Map<String, Integer> SERVICE_PORTS = Map.ofEntries(
        Map.entry("ftp-data", 20), Map.entry("ftp", 21), Map.entry("ssh", 22),
        Map.entry("telnet", 23), Map.entry("smtp", 25), Map.entry("domain", 53),
        Map.entry("bootps", 67), Map.entry("bootpc", 68), Map.entry("http", 80),
        Map.entry("pop3", 110), Map.entry("ntp", 123), Map.entry("imap", 143),
        Map.entry("snmp", 161), Map.entry("ldap", 389), Map.entry("https", 443),
        Map.entry("microsoft-ds", 445), Map.entry("smb", 445), Map.entry("mysql", 3306),
        Map.entry("ms-wbt-server", 3389), Map.entry("rdp", 3389), Map.entry("postgresql", 5432),
        Map.entry("mdns", 5353), Map.entry("http-alt", 8080)
    );

    public ParseResult parseFile(Path filePath, LocalDate defaultDate) throws IOException {
        return parseLines(Files.readAllLines(filePath, StandardCharsets.UTF_8), defaultDate);
    }

    public ParseResult parseLines(List<String> lines, LocalDate defaultDate) {
        List<Packet> packets = new ArrayList<>();
        List<Integer> ignoredLineNumbers = new ArrayList<>();
        for (int index = 0; index < lines.size(); index++) {
            String rawLine = lines.get(index);
            if (rawLine == null || rawLine.trim().isEmpty()) continue;
            Packet packet = parseLine(rawLine.trim(), index + 1, defaultDate);
            if (packet == null) ignoredLineNumbers.add(index + 1);
            else packets.add(packet);
        }
        return new ParseResult(packets, ignoredLineNumbers);
    }

    public Packet parseLine(String line, int lineNumber, LocalDate defaultDate) {
        Matcher arpReply = Pattern.compile("(?i)^(?:(\\d{4}-\\d{2}-\\d{2})\\s+)?(\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)\\s+.*?ARP,?\\s*Reply\\s+([0-9.]+)\\s+is-at\\s+([0-9a-f:]{17}).*$").matcher(line);
        if (arpReply.matches()) {
            try {
                LocalDate date = arpReply.group(1) == null ? defaultDate : LocalDate.parse(arpReply.group(1));
                LocalDateTime timestamp = LocalDateTime.of(date, LocalTime.parse(arpReply.group(2), TIME_FORMATTER));
                return new Packet(lineNumber, timestamp, arpReply.group(2), "ARP",
                    arpReply.group(3), null, null, null, null, null, null,
                    null, null, null, "ARP", parseLength(line), line);
            } catch (DateTimeException ex) { return null; }
        }
        Matcher header = LINE_HEADER_PATTERN.matcher(line);
        if (!header.matches()) return null;

        try {
            String dateText = header.group("date");
            String timeText = header.group("time");
            String ethernetHeader = header.group("ethernet");
            String networkProtocol = header.group("proto").toUpperCase(Locale.ROOT);
            String rest = header.group("rest");
            LocalDate date = dateText == null ? defaultDate : LocalDate.parse(dateText);
            LocalDateTime timestamp = LocalDateTime.of(date, LocalTime.parse(timeText, TIME_FORMATTER));
            HostPort source = splitHostAndPort(header.group("src"));
            HostPort destination = splitHostAndPort(header.group("dst"));

            String flags = findGroup(TCP_FLAGS_PATTERN, rest);
            String dnsQuery = findGroup(DNS_QUERY_PATTERN, rest);
            if (dnsQuery != null) dnsQuery = dnsQuery.replaceAll("\\.+$", "");

            Matcher http = HTTP_REQUEST_PATTERN.matcher(rest);
            String httpMethod = null;
            String httpPath = null;
            String httpVersion = null;
            if (http.find()) {
                httpMethod = http.group(1);
                httpPath = http.group(2);
                httpVersion = http.group(3);
            }

            return new Packet(lineNumber, timestamp, timeText, networkProtocol,
                source.host, source.port, destination.host, destination.port,
                flags, describeTcpFlags(flags), dnsQuery, httpMethod, httpPath, httpVersion,
                resolveTransportProtocol(networkProtocol, rest, flags, dnsQuery),
                parsePacketBytes(ethernetHeader, rest), line);
        } catch (DateTimeException | NumberFormatException exception) {
            return null;
        }
    }

    private static String findGroup(Pattern pattern, String input) {
        Matcher matcher = pattern.matcher(input);
        return matcher.find() ? matcher.group(1) : null;
    }

    private static Long parsePacketBytes(String ethernetHeader, String rest) {
        if (ethernetHeader != null) {
            Long ethernetBytes = parseLength(ethernetHeader);
            if (ethernetBytes != null) return ethernetBytes;
        }
        Matcher wire = WIRE_BYTES_PATTERN.matcher(rest);
        if (wire.find()) return Long.parseLong(wire.group(1));
        return parseLength(rest);
    }

    private static Long parseLength(String text) {
        Matcher length = LENGTH_PATTERN.matcher(text);
        return length.find() ? Long.parseLong(length.group(1)) : null;
    }

    private static String resolveTransportProtocol(String networkProtocol, String rest,
                                                   String flags, String dnsQuery) {
        String upperRest = rest.toUpperCase(Locale.ROOT);
        if ("ARP".equals(networkProtocol)) return "ARP";
        if (networkProtocol.startsWith("ICMP") || upperRest.contains("ICMP")) return "ICMP";
        if (flags != null || upperRest.matches("(?s).*\\bTCP\\b.*")) return "TCP";
        if (dnsQuery != null || upperRest.matches("(?s).*\\bUDP\\b.*")) return "UDP";
        return null;
    }

    private HostPort splitHostAndPort(String endpoint) {
        if (IPV4_ONLY_PATTERN.matcher(endpoint).matches()
                || IPV6_ONLY_PATTERN.matcher(endpoint).matches()) {
            return new HostPort(endpoint, null);
        }
        int lastDot = endpoint.lastIndexOf('.');
        if (lastDot <= 0 || lastDot == endpoint.length() - 1) return new HostPort(endpoint, null);

        String host = endpoint.substring(0, lastDot);
        String portText = endpoint.substring(lastDot + 1);
        if (portText.matches("\\d+")) {
            int port = Integer.parseInt(portText);
            return port <= 65535 ? new HostPort(host, port) : new HostPort(endpoint, null);
        }
        Integer servicePort = SERVICE_PORTS.get(portText.toLowerCase(Locale.ROOT));
        return servicePort == null ? new HostPort(endpoint, null) : new HostPort(host, servicePort);
    }

    public static String describeTcpFlags(String flags) {
        if (flags == null || flags.isEmpty()) return null;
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
                for (char flag : flags.toCharArray()) {
                    switch (flag) {
                        case 'S' -> parts.add("SYN");
                        case '.' -> parts.add("ACK");
                        case 'P' -> parts.add("PSH");
                        case 'F' -> parts.add("FIN");
                        case 'R' -> parts.add("RST");
                        case 'U' -> parts.add("URG");
                        case 'E' -> parts.add("ECE");
                        case 'W' -> parts.add("CWR");
                        default -> parts.add(String.valueOf(flag));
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
            this.packets = List.copyOf(packets);
            this.ignoredLineNumbers = List.copyOf(ignoredLineNumbers);
        }

        public List<Packet> getPackets() { return packets; }
        public List<Integer> getIgnoredLineNumbers() { return ignoredLineNumbers; }
    }
}
