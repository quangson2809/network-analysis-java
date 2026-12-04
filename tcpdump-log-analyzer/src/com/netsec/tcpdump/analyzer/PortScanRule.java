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

public class PortScanRule implements SecurityRule {
    private final int windowSeconds;
    private final int threshold;

    public PortScanRule(int windowSeconds, int threshold) {
        this.windowSeconds = windowSeconds;
        this.threshold = threshold;
    }

    @Override
    public List<Alert> evaluate(List<Packet> packets) {
        Map<String, List<Packet>> bySource = packets.stream()
                .filter(p -> p.getDstPort() != null)
                .collect(Collectors.groupingBy(Packet::getSrcHost, LinkedHashMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : bySource.entrySet()) {
            String src = entry.getKey();
            List<Packet> list = entry.getValue();

            Set<Integer> maxPorts = new HashSet<>();
            int bestLeft = 0;
            int bestRight = -1;

            int left = 0;
            for (int right = 0; right < list.size(); right++) {
                while (Duration.between(list.get(left).getTimestamp(), list.get(right).getTimestamp()).getSeconds() > windowSeconds) {
                    left++;
                }
                Set<Integer> currentPorts = new HashSet<>();
                for (int k = left; k <= right; k++) {
                    currentPorts.add(list.get(k).getDstPort());
                }
                if (currentPorts.size() > maxPorts.size()) {
                    maxPorts = currentPorts;
                    bestLeft = left;
                    bestRight = right;
                }
            }

            if (maxPorts.size() >= threshold && bestRight >= bestLeft) {
                List<Integer> sortedPorts = maxPorts.stream().sorted().toList();
                List<Packet> bestWindow = list.subList(bestLeft, bestRight + 1);

                List<String> evidence = new ArrayList<>();
                evidence.add("Danh sách port bị quét: " + sortedPorts);
                int sampleCount = Math.min(5, bestWindow.size());
                for (int i = 0; i < sampleCount; i++) {
                    evidence.add(formatPacketEvidence(bestWindow.get(i)));
                }

                alerts.add(new Alert(
                        "HIGH",
                        "Reconnaissance / Port Scan",
                        "Phát hiện hành vi quét cổng (Port Scan) từ " + src,
                        "Một địa chỉ IP nguồn liên tục kết nối tới nhiều cổng dịch vụ khác nhau nhằm dò tìm dịch vụ đang mở.",
                        evidence,
                        "Chặn tạm thời IP nguồn trên tường lửa/IPS và đóng các cổng dịch vụ không cần thiết."
                ));
            }
        }
        return alerts;
    }
}