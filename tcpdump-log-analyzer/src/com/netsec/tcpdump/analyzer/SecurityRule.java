package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

import java.util.List;

public interface SecurityRule {
    List<Alert> evaluate(List<Packet> packets);

    default String formatPacketEvidence(Packet p) {
        StringBuilder sb = new StringBuilder();
        sb.append("Line ").append(p.getLineNumber())
                .append(" (").append(p.getTimestamp()).append("): ")
                .append(p.getFormattedSource()).append(" -> ").append(p.getFormattedDestination());
        if (p.getFlags() != null && !p.getFlags().isEmpty()) {
            sb.append(" Flags [").append(p.getFlags()).append("]");
        }
        if (p.getDnsQuery() != null) {
            sb.append(" DNS? ").append(p.getDnsQuery());
        }
        if (p.getHttpMethod() != null) {
            sb.append(" HTTP: ").append(p.getHttpMethod()).append(" ").append(p.getHttpPath());
        }
        return sb.toString();
    }
}