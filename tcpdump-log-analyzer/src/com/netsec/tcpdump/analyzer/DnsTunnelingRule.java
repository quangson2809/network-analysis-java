package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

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
        Map<String, List<Packet>> dnsBySource = packets.stream()
                .filter(p -> p.getDnsQuery() != null)
                .collect(Collectors.groupingBy(Packet::getSrcHost, LinkedHashMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : dnsBySource.entrySet()) {
            String src = entry.getKey();
            List<Packet> list = entry.getValue();

            List<Packet> suspiciousPackets = list.stream()
                    .filter(p -> p.getDnsQuery().length() >= 45)
                    .toList();

            if (list.size() >= threshold || !suspiciousPackets.isEmpty()) {
                List<String> evidence = new ArrayList<>();
                evidence.add("Tổng truy vấn DNS từ " + src + ": " + list.size() + " (ngưỡng: " + threshold + ")");
                List<Packet> sampleSource = suspiciousPackets.isEmpty() ? list : suspiciousPackets;
                int sampleCount = Math.min(5, sampleSource.size());
                for (int i = 0; i < sampleCount; i++) {
                    evidence.add(formatPacketEvidence(sampleSource.get(i)));
                }

                alerts.add(new Alert(
                        "HIGH",
                        "Exfiltration / DNS Tunneling",
                        "Nghi vấn đường hầm DNS (DNS Tunneling) hoặc truy vấn DNS bất thường từ " + src,
                        "Phát hiện tên miền con có độ dài lớn bất thường (dấu hiệu mã hóa dữ liệu tuồn ra ngoài qua DNS) hoặc tần suất truy vấn cao.",
                        evidence,
                        "Kiểm tra tiến trình phát sinh truy vấn DNS trên máy trạm và giám sát lưu lượng tới DNS Resolver."
                ));
            }
        }
        return alerts;
    }
}