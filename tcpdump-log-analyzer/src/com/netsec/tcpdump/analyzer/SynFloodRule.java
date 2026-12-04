package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class SynFloodRule implements SecurityRule {
    private final int windowSeconds;
    private final int threshold;

    public SynFloodRule(int windowSeconds, int threshold) {
        this.windowSeconds = windowSeconds;
        this.threshold = threshold;
    }

    @Override
    public List<Alert> evaluate(List<Packet> packets) {
        Map<String, List<Packet>> packetsBySource = orderedPackets(packets).stream()
            .filter(packet -> "S".equals(packet.getFlags()))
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
                evidence.add("Tổng gói SYN trong " + windowSeconds + "s: " + maxBurst
                    + " (ngưỡng: " + threshold + ")");
                for (Packet packet : window) evidence.add(formatPacketEvidence(packet));

                alerts.add(new Alert("HIGH", "DoS / SYN Flood",
                    "Phát hiện dấu hiệu tấn công TCP SYN Flood từ " + entry.getKey(),
                    "Máy nguồn gửi lượng lớn gói tin TCP SYN khởi tạo kết nối trong thời gian ngắn.",
                    evidence,
                    "Bật cơ chế SYN Cookies trên hệ điều hành và giới hạn tốc độ gói SYN tại firewall."));
            }
        }
        return alerts;
    }
}
