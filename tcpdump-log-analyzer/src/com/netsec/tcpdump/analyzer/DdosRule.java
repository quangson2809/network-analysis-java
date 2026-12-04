package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

public class DdosRule implements SecurityRule {
    private final int windowSeconds;
    private final int packetThreshold;
    private final int minDistinctSources;

    public DdosRule(int windowSeconds, int packetThreshold, int minDistinctSources) {
        this.windowSeconds = windowSeconds;
        this.packetThreshold = packetThreshold;
        this.minDistinctSources = minDistinctSources;
    }

    @Override
    public List<Alert> evaluate(List<Packet> packets) {
        Map<String, List<Packet>> packetsByTarget = orderedPackets(packets).stream()
            .filter(this::isFloodCandidate)
            .collect(Collectors.groupingBy(Packet::getFormattedDestination,
                LinkedHashMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : packetsByTarget.entrySet()) {
            List<Packet> targetPackets = entry.getValue();
            int bestLeft = 0;
            int bestRight = -1;
            int maxPackets = 0;
            Set<String> bestSources = Set.of();
            int left = 0;

            for (int right = 0; right < targetPackets.size(); right++) {
                while (left < right && Duration.between(
                    targetPackets.get(left).getTimestamp(), targetPackets.get(right).getTimestamp()
                ).getSeconds() > windowSeconds) {
                    left++;
                }

                Set<String> sources = new HashSet<>();
                for (int index = left; index <= right; index++) {
                    sources.add(targetPackets.get(index).getSrcHost());
                }
                int count = right - left + 1;
                if (count > maxPackets && count >= packetThreshold
                        && sources.size() >= minDistinctSources) {
                    maxPackets = count;
                    bestSources = sources;
                    bestLeft = left;
                    bestRight = right;
                }
            }

            if (bestRight >= bestLeft) {
                List<Packet> window = targetPackets.subList(bestLeft, bestRight + 1);
                List<String> sortedSources = bestSources.stream().sorted(Comparator.naturalOrder()).toList();
                List<String> evidence = new ArrayList<>();
                evidence.add("Mục tiêu bị tấn công: " + entry.getKey() + " nhận " + maxPackets
                    + " gói từ " + sortedSources.size() + " IP nguồn khác nhau trong "
                    + windowSeconds + "s.");
                evidence.add("Danh sách đầy đủ IP nguồn tham gia: " + sortedSources);
                for (Packet packet : window) evidence.add(formatPacketEvidence(packet));

                alerts.add(new Alert("CRITICAL", "DDoS / Distributed Flood",
                    "Phát hiện tấn công DDoS phân tán nhằm vào " + entry.getKey(),
                    "Nhiều địa chỉ IP nguồn khác nhau gửi lưu lượng lớn tới cùng một mục tiêu trong thời gian ngắn.",
                    evidence,
                    "Kích hoạt Rate Limiting, SYN Cookies và chuyển lưu lượng qua CDN/WAF hoặc dịch vụ chống DDoS."));
            }
        }
        return alerts;
    }

    private boolean isFloodCandidate(Packet packet) {
        return "S".equals(packet.getFlags())
            || "ICMP".equalsIgnoreCase(packet.getTransportProtocol())
            || "ICMP".equalsIgnoreCase(packet.getProtocol())
            || "ICMP6".equalsIgnoreCase(packet.getProtocol())
            || (packet.getRawLine() != null
                && packet.getRawLine().toUpperCase().contains("ICMP"));
    }
}
