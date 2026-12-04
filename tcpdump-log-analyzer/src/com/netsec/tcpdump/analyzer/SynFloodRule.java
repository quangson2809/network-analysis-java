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
        Map<String, List<Packet>> synBySource = packets.stream()
                .filter(p -> "S".equals(p.getFlags()))
                .collect(Collectors.groupingBy(Packet::getSrcHost, LinkedHashMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : synBySource.entrySet()) {
            String src = entry.getKey();
            List<Packet> list = entry.getValue();

            int maxBurst = 0;
            int bestLeft = 0;
            int bestRight = -1;
            int left = 0;
            for (int right = 0; right < list.size(); right++) {
                while (Duration.between(list.get(left).getTimestamp(), list.get(right).getTimestamp()).getSeconds() > windowSeconds) {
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
                List<Packet> bestWindow = list.subList(bestLeft, bestRight + 1);
                List<String> evidence = new ArrayList<>();
                evidence.add("Tổng gói SYN trong " + windowSeconds + "s: " + maxBurst + " (ngưỡng: " + threshold + ")");
                int sampleCount = Math.min(5, bestWindow.size());
                for (int i = 0; i < sampleCount; i++) {
                    evidence.add(formatPacketEvidence(bestWindow.get(i)));
                }

                alerts.add(new Alert(
                        "HIGH",
                        "DoS / SYN Flood",
                        "Phát hiện dấu hiệu tấn công TCP SYN Flood từ " + src,
                        "Máy nguồn gửi lượng lớn gói tin TCP SYN khởi tạo kết nối nửa mở trong thời gian ngắn.",
                        evidence,
                        "Bật cơ chế SYN Cookies trên hệ điều hành, giới hạn tốc độ gói SYN (rate-limit) tại firewall."
                ));
            }
        }
        return alerts;
    }
}