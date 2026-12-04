package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class IcmpFloodRule implements SecurityRule {
    private final int windowSeconds;
    private final int threshold;

    public IcmpFloodRule(int windowSeconds, int threshold) {
        this.windowSeconds = windowSeconds;
        this.threshold = threshold;
    }

    @Override
    public List<Alert> evaluate(List<Packet> packets) {
        Map<String, List<Packet>> packetsBySource = orderedPackets(packets).stream()
            .filter(packet -> "ICMP".equalsIgnoreCase(packet.getTransportProtocol())
                || "ICMP".equalsIgnoreCase(packet.getProtocol())
                || "ICMP6".equalsIgnoreCase(packet.getProtocol())
                || (packet.getRawLine() != null
                    && packet.getRawLine().toUpperCase().contains("ICMP")))
            .collect(Collectors.groupingBy(Packet::getSrcHost, LinkedHashMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : packetsBySource.entrySet()) {
            List<Packet> sourcePackets = entry.getValue();
            int maxBurst = 0;
            int bestLeft = 0;
            int bestRight = -1;
            int left = 0;

            for (int right = 0; right < sourcePackets.size(); right++) {
                while (left < right && Duration.between(
                    sourcePackets.get(left).getTimestamp(), sourcePackets.get(right).getTimestamp()
                ).getSeconds() > windowSeconds) {
                    left++;
                }
                int count = right - left + 1;
                if (count > maxBurst) {
                    maxBurst = count;
                    bestLeft = left;
                    bestRight = right;
                }
            }

            if (maxBurst >= threshold && bestRight >= bestLeft) {
                List<Packet> window = sourcePackets.subList(bestLeft, bestRight + 1);
                List<String> evidence = new ArrayList<>();
                evidence.add("Tổng gói ICMP trong " + windowSeconds + "s: " + maxBurst
                    + " (ngưỡng: " + threshold + ")");
                for (Packet packet : window) evidence.add(formatPacketEvidence(packet));

                alerts.add(new Alert("MEDIUM", "DoS / ICMP Flood",
                    "Phát hiện lưu lượng ICMP Flood bất thường từ " + entry.getKey(),
                    "Lưu lượng gói tin ICMP vượt ngưỡng cho phép, có thể gây nghẽn băng thông hoặc dò sống hàng loạt.",
                    evidence,
                    "Giới hạn băng thông ICMP Echo Request hoặc chặn ICMP từ mạng ngoài tại biên mạng."));
            }
        }
        return alerts;
    }
}
