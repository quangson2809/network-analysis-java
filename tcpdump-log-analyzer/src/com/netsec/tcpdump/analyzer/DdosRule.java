package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

public class DdosRule implements SecurityRule {
    private static final int MAX_EVIDENCE_IPS = 20;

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
        Map<String, List<Packet>> byTarget = packets.stream()
                .filter(p -> "S".equals(p.getFlags())
                        || "ICMP".equalsIgnoreCase(p.getProtocol())
                        || p.getRawLine().contains("ICMP"))
                .collect(Collectors.groupingBy(
                        Packet::getFormattedDestination,
                        LinkedHashMap::new,
                        Collectors.toList()
                ));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : byTarget.entrySet()) {
            String target = entry.getKey();
            List<Packet> list = entry.getValue();

            int maxPackets = 0;
            Set<String> bestSources = Set.of();
            int bestLeft = 0;
            int bestRight = -1;

            int left = 0;
            for (int right = 0; right < list.size(); right++) {
                while (Duration.between(list.get(left).getTimestamp(), list.get(right).getTimestamp()).getSeconds() > windowSeconds) {
                    left++;
                }

                int count = right - left + 1;
                Set<String> uniqueSources = new HashSet<>();
                for (int k = left; k <= right; k++) {
                    uniqueSources.add(list.get(k).getSrcHost());
                }

                if (count >= packetThreshold && uniqueSources.size() >= minDistinctSources && count > maxPackets) {
                    maxPackets = count;
                    bestSources = uniqueSources;
                    bestLeft = left;
                    bestRight = right;
                }
            }

            if (bestRight >= bestLeft) {
                List<Packet> bestWindow = list.subList(bestLeft, bestRight + 1);
                List<String> evidence = new ArrayList<>();
                evidence.add("Mục tiêu bị tấn công: " + target + " nhận " + maxPackets
                        + " gói từ " + bestSources.size() + " IP nguồn khác nhau trong " + windowSeconds + "s");

                List<String> displayedIps = bestSources.stream()
                        .sorted()
                        .limit(MAX_EVIDENCE_IPS)
                        .toList();
                String ipSummary = displayedIps.toString();
                if (bestSources.size() > MAX_EVIDENCE_IPS) {
                    ipSummary += " ... (hiển thị " + MAX_EVIDENCE_IPS + "/" + bestSources.size() + " IP)";
                }
                evidence.add("Danh sách IP nguồn tham gia: " + ipSummary);

                int sampleCount = Math.min(20, bestWindow.size());
                for (int i = 0; i < sampleCount; i++) {
                    evidence.add(formatPacketEvidence(bestWindow.get(i)));
                }

                alerts.add(new Alert(
                        "CRITICAL",
                        "DDoS / Distributed Flood",
                        "Phát hiện tấn công DDoS phân tán nhằm vào " + target,
                        "Nhiều địa chỉ IP nguồn khác nhau đồng loạt gửi lưu lượng lớn tới cùng một mục tiêu trong thời gian ngắn.",
                        evidence,
                        "Kích hoạt cơ chế chống DDoS (Rate-limiting theo đích, SYN Cookies, Geo-blocking hoặc chuyển lưu lượng qua CDN/WAF)."
                ));
            }
        }
        return alerts;
    }
}