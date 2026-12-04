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
        LocalDateTime timeStart = packets.stream()
            .map(Packet::getTimestamp)
            .min(LocalDateTime::compareTo)
            .orElse(null);

        LocalDateTime timeEnd = packets.stream()
            .map(Packet::getTimestamp)
            .max(LocalDateTime::compareTo)
            .orElse(null);

        Map<String, Long> topSources = countAndSort(
            packets.stream().map(Packet::getSrcHost), 10
        );
        Map<String, Long> topDestinations = countAndSort(
            packets.stream().map(Packet::getDstHost), 10
        );
        Map<Integer, Long> destinationPorts = countAndSort(
            packets.stream().map(Packet::getDstPort).filter(Objects::nonNull), 15
        );
        Map<String, Long> tcpFlags = countAndSort(
            packets.stream().map(Packet::getFlags).filter(f -> f != null && !f.isEmpty()), 15
        );
        Map<String, Long> dnsQueries = countAndSort(
            packets.stream().map(Packet::getDnsQuery).filter(Objects::nonNull), 15
        );
        List<HostConversation> conversations = buildConversations(packets);

        return new TrafficStatistics(
            packets.size(),
            ignoredLineNumbers.size(),
            ignoredLineNumbers,
            timeStart,
            timeEnd,
            topSources,
            topDestinations,
            destinationPorts,
            tcpFlags,
            dnsQueries,
            conversations
        );
    }

    private List<HostConversation> buildConversations(List<Packet> packets) {
        Map<String, ConversationAccumulator> map = new LinkedHashMap<>();

        for (Packet p : packets) {
            String src = p.getSrcHost();
            String dst = p.getDstHost();
            if (src == null || dst == null) {
                continue;
            }

            String canonicalKey = (src.compareTo(dst) <= 0) ? (src + "\0" + dst) : (dst + "\0" + src);
            ConversationAccumulator acc = map.computeIfAbsent(
                canonicalKey,
                k -> new ConversationAccumulator(src, dst, map.size())
            );
            acc.recordPacket(src);
        }

        List<HostConversation> list = new ArrayList<>();
        for (ConversationAccumulator acc : map.values()) {
            list.add(acc.toModel());
        }

        list.sort((c1, c2) -> {
            int cmpA = compareHosts(c1.getAddressA(), c2.getAddressA());
            return (cmpA != 0) ? cmpA : compareHosts(c1.getAddressB(), c2.getAddressB());
        });

        return list;
    }

    private int compareHosts(String h1, String h2) {
        if (IPV4_PATTERN.matcher(h1).matches() && IPV4_PATTERN.matcher(h2).matches()) {
            String[] octets1 = h1.split("\\.");
            String[] octets2 = h2.split("\\.");
            for (int i = 0; i < 4; i++) {
                int diff = Integer.compare(Integer.parseInt(octets1[i]), Integer.parseInt(octets2[i]));
                if (diff != 0) {
                    return diff;
                }
            }
            return 0;
        }
        return h1.compareToIgnoreCase(h2);
    }

    private static class ConversationAccumulator {
        private final String addressA;
        private final String addressB;
        private final int streamId;
        private long packetsAToB;
        private long packetsBToA;

        ConversationAccumulator(String addressA, String addressB, int streamId) {
            this.addressA = addressA;
            this.addressB = addressB;
            this.streamId = streamId;
        }

        void recordPacket(String srcHost) {
            if (addressA.equals(srcHost)) {
                packetsAToB++;
            } else {
                packetsBToA++;
            }
        }

        HostConversation toModel() {
            return new HostConversation(addressA, addressB, streamId, packetsAToB, packetsBToA);
        }
    }

    private <T> Map<T, Long> countAndSort(java.util.stream.Stream<T> stream, int limit) {
        Map<T, Long> counts = stream.collect(
            Collectors.groupingBy(Function.identity(), Collectors.counting())
        );
        return counts.entrySet().stream()
            .sorted(Map.Entry.comparingByValue(Comparator.reverseOrder()))
            .limit(limit)
            .collect(Collectors.toMap(
                Map.Entry::getKey,
                Map.Entry::getValue,
                (a, b) -> a,
                LinkedHashMap::new
            ));
    }
}
