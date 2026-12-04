package com.netsec.tcpdump.report;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.AnalysisConfig;
import com.netsec.tcpdump.model.HostConversation;
import com.netsec.tcpdump.model.TrafficStatistics;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;

public class JsonReportWriter {

    public void write(AnalysisConfig config, TrafficStatistics stats, List<Alert> alerts) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"input_file\": \"").append(escape(config.getInputFile().toString())).append("\",\n");
        sb.append("  \"parsed_packets\": ").append(stats.getParsedPackets()).append(",\n");
        sb.append("  \"ignored_non_empty_lines\": ").append(stats.getIgnoredNonEmptyLines()).append(",\n");
        sb.append("  \"time_start\": \"").append(stats.getTimeStart() != null ? stats.getTimeStart() : "").append("\",\n");
        sb.append("  \"time_end\": \"").append(stats.getTimeEnd() != null ? stats.getTimeEnd() : "").append("\",\n");

        sb.append("  \"statistics\": {\n");
        appendMap(sb, 2, "top_sources", stats.getTopSources(), true);
        appendMap(sb, 2, "top_destinations", stats.getTopDestinations(), true);
        appendMap(sb, 2, "destination_ports", stats.getDestinationPorts(), true);
        appendMap(sb, 2, "tcp_flags", stats.getTcpFlags(), true);
        appendMap(sb, 2, "dns_queries", stats.getDnsQueries(), true);
        appendConversations(sb, 2, "conversations", stats.getConversations(), false);
        sb.append("  },\n");

        sb.append("  \"alerts\": [\n");
        for (int i = 0; i < alerts.size(); i++) {
            Alert a = alerts.get(i);
            sb.append("    {\n");
            appendJsonField(sb, 3, "severity", a.getSeverity(), true);
            appendJsonField(sb, 3, "category", a.getCategory(), true);
            appendJsonField(sb, 3, "title", a.getTitle(), true);
            appendJsonField(sb, 3, "description", a.getDescription(), true);
            sb.append("      \"evidence\": [\n");
            List<String> evList = a.getEvidence();
            for (int j = 0; j < evList.size(); j++) {
                sb.append("        \"").append(escape(evList.get(j))).append("\"")
                  .append(j < evList.size() - 1 ? "," : "").append("\n");
            }
            sb.append("      ],\n");
            appendJsonField(sb, 3, "recommendation", a.getRecommendation(), false);
            sb.append("    }").append(i < alerts.size() - 1 ? "," : "").append("\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");

        Files.writeString(config.getOutputJsonFile(), sb.toString(), StandardCharsets.UTF_8);
    }

    private <K> void appendMap(StringBuilder sb, int indent, String key, Map<K, Long> map, boolean comma) {
        String pad = "  ".repeat(indent);
        String inner = "  ".repeat(indent + 1);
        sb.append(pad).append("\"").append(escape(key)).append("\": {\n");
        int idx = 0;
        for (Map.Entry<K, Long> entry : map.entrySet()) {
            sb.append(inner).append("\"").append(escape(String.valueOf(entry.getKey()))).append("\": ")
              .append(entry.getValue())
              .append(idx < map.size() - 1 ? "," : "").append("\n");
            idx++;
        }
        sb.append(pad).append("}").append(comma ? "," : "").append("\n");
    }

    private void appendConversations(StringBuilder sb, int indent, String key,
                                     List<HostConversation> list, boolean comma) {
        String pad = "  ".repeat(indent);
        String itemPad = "  ".repeat(indent + 1);
        sb.append(pad).append("\"").append(escape(key)).append("\": [\n");
        for (int i = 0; i < list.size(); i++) {
            HostConversation c = list.get(i);
            sb.append(itemPad).append("{\n");
            appendJsonField(sb, indent + 2, "address_a", c.getAddressA(), true);
            appendJsonField(sb, indent + 2, "address_b", c.getAddressB(), true);
            appendJsonNumber(sb, indent + 2, "packets", c.getTotalPackets(), true);
            appendJsonNumber(sb, indent + 2, "stream_id", c.getStreamId(), true);
            appendJsonNumber(sb, indent + 2, "packets_a_to_b", c.getPacketsAToB(), true);
            appendJsonNumber(sb, indent + 2, "packets_b_to_a", c.getPacketsBToA(), false);
            sb.append(itemPad).append("}").append(i < list.size() - 1 ? "," : "").append("\n");
        }
        sb.append(pad).append("]").append(comma ? "," : "").append("\n");
    }

    private void appendJsonField(StringBuilder sb, int indent, String key, String value, boolean comma) {
        String pad = "  ".repeat(indent);
        sb.append(pad).append("\"").append(escape(key)).append("\": \"")
          .append(escape(value != null ? value : "")).append("\"")
          .append(comma ? "," : "").append("\n");
    }

    private void appendJsonNumber(StringBuilder sb, int indent, String key, long value, boolean comma) {
        String pad = "  ".repeat(indent);
        sb.append(pad).append("\"").append(escape(key)).append("\": ")
          .append(value)
          .append(comma ? "," : "").append("\n");
    }

    private String escape(String s) {
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
