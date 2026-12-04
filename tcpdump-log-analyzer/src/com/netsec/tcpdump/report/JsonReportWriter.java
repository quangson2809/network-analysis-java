package com.netsec.tcpdump.report;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.AnalysisConfig;
import com.netsec.tcpdump.model.HostConversation;
import com.netsec.tcpdump.model.Packet;
import com.netsec.tcpdump.model.TrafficStatistics;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

public class JsonReportWriter {
    public void write(AnalysisConfig config, TrafficStatistics stats,
                      List<Alert> alerts) throws IOException {
        write(config, stats, alerts, List.of());
    }

    public void write(AnalysisConfig config, TrafficStatistics stats,
                      List<Alert> alerts, List<Packet> packets) throws IOException {
        StringBuilder json = new StringBuilder(4096);
        json.append("{\n");
        appendStringField(json, 1, "input_file", config.getInputFile().toString(), true);
        appendNumberField(json, 1, "parsed_packets", stats.getParsedPackets(), true);
        appendNumberField(json, 1, "ignored_non_empty_lines", stats.getIgnoredNonEmptyLines(), true);
        appendNumberArray(json, 1, "ignored_line_numbers", stats.getIgnoredLineNumbers(), true);
        appendStringField(json, 1, "time_start", stringOrEmpty(stats.getTimeStart()), true);
        appendStringField(json, 1, "time_end", stringOrEmpty(stats.getTimeEnd()), true);

        json.append("  \"statistics\": {\n");
        appendMap(json, 2, "protocols", stats.getProtocolCounts(), true);
        appendMap(json, 2, "top_sources", stats.getTopSources(), true);
        appendMap(json, 2, "top_destinations", stats.getTopDestinations(), true);
        appendMap(json, 2, "destination_ports", stats.getDestinationPorts(), true);
        appendMap(json, 2, "tcp_flags", stats.getTcpFlags(), true);
        appendMap(json, 2, "dns_queries", stats.getDnsQueries(), true);
        appendConversations(json, 2, "conversations", stats.getConversations(), false);
        json.append("  },\n");

        appendPackets(json, packets, true);
        appendAlerts(json, alerts, false);
        json.append("}\n");

        Path output = config.getOutputJsonFile().toAbsolutePath();
        Path parent = output.getParent();
        if (parent != null) Files.createDirectories(parent);
        Files.writeString(output, json.toString(), StandardCharsets.UTF_8);
    }

    private void appendPackets(StringBuilder json, List<Packet> packets, boolean comma) {
        json.append("  \"packets\": [\n");
        for (int index = 0; index < packets.size(); index++) {
            Packet packet = packets.get(index);
            json.append("    {\n");
            appendNumberField(json, 3, "line_number", packet.getLineNumber(), true);
            appendStringField(json, 3, "timestamp", stringOrEmpty(packet.getTimestamp()), true);
            appendStringField(json, 3, "raw_timestamp", packet.getRawTimestamp(), true);
            appendStringField(json, 3, "network_protocol", packet.getProtocol(), true);
            appendStringField(json, 3, "transport_protocol", packet.getTransportProtocol(), true);
            appendStringField(json, 3, "source_host", packet.getSrcHost(), true);
            appendNumberOrNullField(json, 3, "source_port", packet.getSrcPort(), true);
            appendStringField(json, 3, "destination_host", packet.getDstHost(), true);
            appendNumberOrNullField(json, 3, "destination_port", packet.getDstPort(), true);
            appendNumberOrNullField(json, 3, "packet_bytes", packet.getPacketBytes(), true);
            appendStringField(json, 3, "tcp_flags", packet.getFlags(), true);
            appendStringField(json, 3, "tcp_flag_meaning", packet.getTcpFlagMeaning(), true);
            appendStringField(json, 3, "dns_query", packet.getDnsQuery(), true);
            appendStringField(json, 3, "http_method", packet.getHttpMethod(), true);
            appendStringField(json, 3, "http_path", packet.getHttpPath(), true);
            appendStringField(json, 3, "http_version", packet.getHttpVersion(), true);
            appendStringField(json, 3, "raw_line", packet.getRawLine(), false);
            json.append("    }").append(index < packets.size() - 1 ? "," : "").append("\n");
        }
        json.append("  ]").append(comma ? "," : "").append("\n");
    }

    private void appendAlerts(StringBuilder json, List<Alert> alerts, boolean comma) {
        json.append("  \"alerts\": [\n");
        for (int index = 0; index < alerts.size(); index++) {
            Alert alert = alerts.get(index);
            json.append("    {\n");
            appendStringField(json, 3, "severity", alert.getSeverity(), true);
            appendStringField(json, 3, "category", alert.getCategory(), true);
            appendStringField(json, 3, "title", alert.getTitle(), true);
            appendStringField(json, 3, "description", alert.getDescription(), true);
            appendStringArray(json, 3, "evidence", alert.getEvidence(), true);
            appendStringField(json, 3, "recommendation", alert.getRecommendation(), false);
            json.append("    }").append(index < alerts.size() - 1 ? "," : "").append("\n");
        }
        json.append("  ]").append(comma ? "," : "").append("\n");
    }

    private void appendConversations(StringBuilder json, int indent, String key,
                                     List<HostConversation> conversations, boolean comma) {
        String pad = "  ".repeat(indent);
        String itemPad = "  ".repeat(indent + 1);
        json.append(pad).append("\"").append(escape(key)).append("\": [\n");
        for (int index = 0; index < conversations.size(); index++) {
            HostConversation conversation = conversations.get(index);
            json.append(itemPad).append("{\n");
            appendStringField(json, indent + 2, "address_a", conversation.getAddressA(), true);
            appendStringField(json, indent + 2, "address_b", conversation.getAddressB(), true);
            appendNumberField(json, indent + 2, "packets", conversation.getTotalPackets(), true);
            appendNumberOrNullField(json, indent + 2, "bytes", conversation.getTotalBytes(), true);
            appendNumberField(json, indent + 2, "stream_id", conversation.getStreamId(), true);
            appendNumberField(json, indent + 2, "packets_a_to_b", conversation.getPacketsAToB(), true);
            appendNumberField(json, indent + 2, "packets_b_to_a", conversation.getPacketsBToA(), true);
            appendNumberOrNullField(json, indent + 2, "bytes_a_to_b", conversation.getBytesAToB(), true);
            appendNumberOrNullField(json, indent + 2, "bytes_b_to_a", conversation.getBytesBToA(), false);
            json.append(itemPad).append("}").append(index < conversations.size() - 1 ? "," : "").append("\n");
        }
        json.append(pad).append("]").append(comma ? "," : "").append("\n");
    }

    private <K> void appendMap(StringBuilder json, int indent, String key,
                               Map<K, Long> values, boolean comma) {
        String pad = "  ".repeat(indent);
        String inner = "  ".repeat(indent + 1);
        json.append(pad).append("\"").append(escape(key)).append("\": {\n");
        int index = 0;
        for (Map.Entry<K, Long> entry : values.entrySet()) {
            json.append(inner).append("\"").append(escape(String.valueOf(entry.getKey())))
                .append("\": ").append(entry.getValue())
                .append(++index < values.size() ? "," : "").append("\n");
        }
        json.append(pad).append("}").append(comma ? "," : "").append("\n");
    }

    private void appendStringField(StringBuilder json, int indent, String key,
                                   String value, boolean comma) {
        json.append("  ".repeat(indent)).append("\"").append(escape(key)).append("\": \"")
            .append(escape(value == null ? "" : value)).append("\"")
            .append(comma ? "," : "").append("\n");
    }

    private void appendNumberField(StringBuilder json, int indent, String key,
                                   long value, boolean comma) {
        json.append("  ".repeat(indent)).append("\"").append(escape(key)).append("\": ")
            .append(value).append(comma ? "," : "").append("\n");
    }

    private void appendNumberOrNullField(StringBuilder json, int indent, String key,
                                         Number value, boolean comma) {
        json.append("  ".repeat(indent)).append("\"").append(escape(key)).append("\": ")
            .append(value == null ? "null" : value).append(comma ? "," : "").append("\n");
    }

    private void appendStringArray(StringBuilder json, int indent, String key,
                                   List<String> values, boolean comma) {
        json.append("  ".repeat(indent)).append("\"").append(escape(key)).append("\": [\n");
        for (int index = 0; index < values.size(); index++) {
            json.append("  ".repeat(indent + 1)).append("\"")
                .append(escape(values.get(index))).append("\"")
                .append(index < values.size() - 1 ? "," : "").append("\n");
        }
        json.append("  ".repeat(indent)).append("]").append(comma ? "," : "").append("\n");
    }

    private void appendNumberArray(StringBuilder json, int indent, String key,
                                   List<Integer> values, boolean comma) {
        json.append("  ".repeat(indent)).append("\"").append(escape(key)).append("\": [");
        for (int index = 0; index < values.size(); index++) {
            if (index > 0) json.append(", ");
            json.append(values.get(index));
        }
        json.append("]").append(comma ? "," : "").append("\n");
    }

    private String stringOrEmpty(Object value) {
        return value == null ? "" : value.toString();
    }

    private String escape(String value) {
        return value.replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\b", "\\b")
            .replace("\f", "\\f")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t");
    }
}
