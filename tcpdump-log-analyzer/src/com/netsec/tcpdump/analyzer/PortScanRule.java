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
        Map<String, List<Packet>> packetsBySource = orderedPackets(packets).stream()
            .filter(packet -> packet.getDstPort() != null)
            .collect(Collectors.groupingBy(Packet::getSrcHost, LinkedHashMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : packetsBySource.entrySet()) {
            List<Packet> sourcePackets = entry.getValue();
            Set<Integer> bestPorts = new HashSet<>();
            int bestLeft = 0;
            int bestRight = -1;
            int left = 0;

            for (int right = 0; right < sourcePackets.size(); right++) {
                while (left < right && Duration.between(
                    sourcePackets.get(left).getTimestamp(), sourcePackets.get(right).getTimestamp()
                ).getSeconds() > windowSeconds) {
                    left++;
                }
                Set<Integer> currentPorts = new HashSet<>();
                for (int index = left; index <= right; index++) {
                    currentPorts.add(sourcePackets.get(index).getDstPort());
                }
                if (currentPorts.size() > bestPorts.size()) {
                    bestPorts = currentPorts;
                    bestLeft = left;
                    bestRight = right;
                }
            }

            if (bestPorts.size() >= threshold && bestRight >= bestLeft) {
                List<Integer> sortedPorts = bestPorts.stream().sorted().toList();
                List<Packet> window = sourcePackets.subList(bestLeft, bestRight + 1);
                List<String> evidence = new ArrayList<>();
                evidence.add("Danh sách port bị quét: " + sortedPorts);
                evidence.add("Số port đích khác nhau trong cửa sổ: " + sortedPorts.size());
                for (Packet packet : window) evidence.add(formatPacketEvidence(packet));

                alerts.add(new Alert("HIGH", "Reconnaissance / Port Scan",
                    "Phát hiện hành vi quét cổng (Port Scan) từ " + entry.getKey(),
                    "Một địa chỉ IP nguồn liên tục kết nối tới nhiều cổng dịch vụ khác nhau nhằm dò tìm dịch vụ đang mở.",
                    evidence,
                    "Chặn tạm thời IP nguồn trên tường lửa/IPS và đóng các cổng dịch vụ không cần thiết."));
            }
        }
        return alerts;
    }
}
