package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.HostConversation;
import com.netsec.tcpdump.model.Packet;
import com.netsec.tcpdump.model.TrafficStatistics;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class TrafficStatisticsBuilder {
    private static final Pattern IPV4_PATTERN =
        Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");

    public TrafficStatistics build(List<Packet> packets, List<Integer> ignoredLineNumbers) {
        LocalDateTime timeStart = packets.stream().map(Packet::getTimestamp)
            .filter(Objects::nonNull).min(LocalDateTime::compareTo).orElse(null);
        LocalDateTime timeEnd = packets.stream().map(Packet::getTimestamp)
            .filter(Objects::nonNull).max(LocalDateTime::compareTo).orElse(null);

        return new TrafficStatistics(packets.size(), ignoredLineNumbers.size(), ignoredLineNumbers,
            timeStart, timeEnd, buildProtocolCounts(packets),
            countAndSort(packets.stream().map(Packet::getSrcHost)),
            countAndSort(packets.stream().map(Packet::getDstHost)),
            countAndSort(packets.stream().map(Packet::getDstPort).filter(Objects::nonNull)),
            countAndSort(packets.stream().map(Packet::getFlags)
                .filter(value -> value != null && !value.isEmpty())),
            countAndSort(packets.stream().map(Packet::getDnsQuery).filter(Objects::nonNull)),
            buildConversations(packets));
    }

    private Map<String, Long> buildProtocolCounts(List<Packet> packets) {
        Map<String, Long> counts = new LinkedHashMap<>();
        counts.put("Frames", (long) packets.size());
        for (Packet packet : packets) {
            String network = packet.getProtocol();
            if ("IP".equalsIgnoreCase(network)) increment(counts, "IPv4");
            if ("IP6".equalsIgnoreCase(network)) increment(counts, "IPv6");
            if ("ARP".equalsIgnoreCase(network)) increment(counts, "ARP");

            String transport = packet.getTransportProtocol();
            if (transport != null && !("ARP".equalsIgnoreCase(network)
                    && "ARP".equalsIgnoreCase(transport))) {
                increment(counts, transport.toUpperCase());
            }
            String rawLine = packet.getRawLine();
            if (rawLine != null && rawLine.toLowerCase().contains("ethertype")) {
                increment(counts, "Ethernet");
            }
        }
        return counts.entrySet().stream()
            .sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder())
                .thenComparing(Map.Entry::getKey))
            .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue,
                (first, second) -> first, LinkedHashMap::new));
    }

    private void increment(Map<String, Long> counts, String key) {
        counts.merge(key, 1L, Long::sum);
    }

    private List<HostConversation> buildConversations(List<Packet> packets) {
        Map<String, ConversationAccumulator> byHostPair = new LinkedHashMap<>();
        for (Packet packet : packets) {
            String source = packet.getSrcHost();
            String destination = packet.getDstHost();
            if (source == null || destination == null) continue;

            boolean sourceIsA = compareHosts(source, destination) <= 0;
            String addressA = sourceIsA ? source : destination;
            String addressB = sourceIsA ? destination : source;
            String key = addressA + "\u0000" + addressB;
            ConversationAccumulator accumulator = byHostPair.computeIfAbsent(
                key, ignored -> new ConversationAccumulator(addressA, addressB));
            accumulator.record(sourceIsA, packet.getPacketBytes());
        }

        List<ConversationAccumulator> sorted = new ArrayList<>(byHostPair.values());
        sorted.sort(Comparator.comparing((ConversationAccumulator item) -> item.addressA,
                this::compareHosts).thenComparing(item -> item.addressB, this::compareHosts));

        List<HostConversation> result = new ArrayList<>(sorted.size());
        for (int index = 0; index < sorted.size(); index++) {
            result.add(sorted.get(index).toModel(index));
        }
        return result;
    }

    private int compareHosts(String first, String second) {
        if (IPV4_PATTERN.matcher(first).matches() && IPV4_PATTERN.matcher(second).matches()) {
            String[] firstOctets = first.split("\\.");
            String[] secondOctets = second.split("\\.");
            for (int index = 0; index < 4; index++) {
                int comparison = Integer.compare(Integer.parseInt(firstOctets[index]),
                    Integer.parseInt(secondOctets[index]));
                if (comparison != 0) return comparison;
            }
            return 0;
        }
        return first.compareToIgnoreCase(second);
    }

    private static class ConversationAccumulator {
        private final String addressA;
        private final String addressB;
        private long packetsAToB;
        private long packetsBToA;
        private long bytesAToB;
        private long bytesBToA;
        private boolean bytesAToBComplete = true;
        private boolean bytesBToAComplete = true;

        private ConversationAccumulator(String addressA, String addressB) {
            this.addressA = addressA;
            this.addressB = addressB;
        }

        private void record(boolean sourceIsA, Long packetBytes) {
            if (sourceIsA) {
                packetsAToB++;
                if (packetBytes == null) bytesAToBComplete = false;
                else bytesAToB += packetBytes;
            } else {
                packetsBToA++;
                if (packetBytes == null) bytesBToAComplete = false;
                else bytesBToA += packetBytes;
            }
        }

        private HostConversation toModel(int streamId) {
            return new HostConversation(addressA, addressB, streamId,
                packetsAToB, packetsBToA,
                bytesAToBComplete ? bytesAToB : null,
                bytesBToAComplete ? bytesBToA : null);
        }
    }

    private <T> Map<T, Long> countAndSort(java.util.stream.Stream<T> values) {
        Map<T, Long> counts = values.collect(Collectors.groupingBy(Function.identity(),
            Collectors.counting()));
        return counts.entrySet().stream()
            .sorted(Map.Entry.<T, Long>comparingByValue(Comparator.reverseOrder())
                .thenComparing(entry -> String.valueOf(entry.getKey()), String.CASE_INSENSITIVE_ORDER))
            .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue,
                (first, second) -> first, LinkedHashMap::new));
    }
}
