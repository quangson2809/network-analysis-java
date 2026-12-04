package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class DnsTunnelingRule implements SecurityRule {
    private final int windowSeconds;
    private final int threshold;

    public DnsTunnelingRule(int windowSeconds, int threshold) {
        this.windowSeconds = windowSeconds;
        this.threshold = threshold;
    }

    @Override
    public List<Alert> evaluate(List<Packet> packets) {
        Map<String, List<Packet>> dnsBySource = orderedPackets(packets).stream()
            .filter(packet -> packet.getDnsQuery() != null)
            .collect(Collectors.groupingBy(Packet::getSrcHost,
                LinkedHashMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : dnsBySource.entrySet()) {
            List<Packet> queries = entry.getValue();
            int bestLeft = 0;
            int bestRight = -1;
            int maxBurst = 0;
            int left = 0;

            for (int right = 0; right < queries.size(); right++) {
                while (left < right && Duration.between(
                    queries.get(left).getTimestamp(), queries.get(right).getTimestamp()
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

            List<Packet> suspiciousLongQueries = queries.stream()
                .filter(packet -> packet.getDnsQuery().length() >= 45)
                .toList();
            boolean frequencyExceeded = maxBurst >= threshold;
            if (!frequencyExceeded && suspiciousLongQueries.isEmpty()) continue;

            List<Packet> evidencePackets = frequencyExceeded
                ? queries.subList(bestLeft, bestRight + 1) : suspiciousLongQueries;
            List<String> evidence = new ArrayList<>();
            evidence.add("Tổng truy vấn DNS từ " + entry.getKey() + ": " + queries.size());
            evidence.add("Số truy vấn lớn nhất trong " + windowSeconds + "s: " + maxBurst
                + " (ngưỡng: " + threshold + ")");
            evidence.add("Số truy vấn có tên miền dài từ 45 ký tự: " + suspiciousLongQueries.size());
            for (Packet packet : evidencePackets) evidence.add(formatPacketEvidence(packet));

            alerts.add(new Alert("HIGH", "Exfiltration / DNS Tunneling",
                "Nghi vấn đường hầm DNS hoặc truy vấn DNS bất thường từ " + entry.getKey(),
                "Phát hiện tần suất truy vấn cao trong cửa sổ thời gian hoặc tên miền con có độ dài lớn bất thường.",
                evidence,
                "Kiểm tra tiến trình phát sinh DNS trên máy trạm và giám sát lưu lượng tới DNS Resolver."));
        }
        return alerts;
    }
}
