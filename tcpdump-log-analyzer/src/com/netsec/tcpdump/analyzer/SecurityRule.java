package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

import java.util.Comparator;
import java.util.List;

public interface SecurityRule {
    List<Alert> evaluate(List<Packet> packets);

    default List<Packet> orderedPackets(List<Packet> packets) {
        return packets.stream()
            .sorted(Comparator.comparing(Packet::getTimestamp,
                Comparator.nullsLast(Comparator.naturalOrder())))
            .toList();
    }

    default String formatPacketEvidence(Packet packet) {
        StringBuilder evidence = new StringBuilder();
        evidence.append("Line ").append(packet.getLineNumber())
            .append(" (").append(packet.getTimestamp()).append("): ")
            .append(packet.getFormattedSource()).append(" -> ")
            .append(packet.getFormattedDestination());
        if (packet.getFlags() != null && !packet.getFlags().isEmpty()) {
            evidence.append(" Flags [").append(packet.getFlags()).append("]");
        }
        if (packet.getDnsQuery() != null) evidence.append(" DNS? ").append(packet.getDnsQuery());
        if (packet.getHttpMethod() != null) {
            evidence.append(" HTTP: ").append(packet.getHttpMethod()).append(" ").append(packet.getHttpPath());
        }
        if (packet.getPacketBytes() != null) evidence.append(" length ").append(packet.getPacketBytes());
        return evidence.toString();
    }
}
