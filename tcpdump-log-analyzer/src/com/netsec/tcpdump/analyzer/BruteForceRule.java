package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

public class BruteForceRule implements SecurityRule {
    private static final Set<Integer> AUTH_PORTS = Set.of(21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080);

    private final int windowSeconds;
    private final int threshold;

    public BruteForceRule(int windowSeconds, int threshold) {
        this.windowSeconds = windowSeconds;
        this.threshold = threshold;
    }

    @Override
    public List<Alert> evaluate(List<Packet> packets) {
        Map<String, List<Packet>> attemptsByPair = packets.stream()
                .filter(this::isAuthAttempt)
                .collect(Collectors.groupingBy(
                        p -> p.getSrcHost() + " -> " + p.getFormattedDestination(),
                        LinkedHashMap::new,
                        Collectors.toList()
                ));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : attemptsByPair.entrySet()) {
            String flow = entry.getKey();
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
                evidence.add("Số lần thử kết nối/xác thực trong " + windowSeconds + "s: " + maxBurst + " (ngưỡng: " + threshold + ")");
                int sampleCount = Math.min(5, bestWindow.size());
                for (int i = 0; i < sampleCount; i++) {
                    evidence.add(formatPacketEvidence(bestWindow.get(i)));
                }

                alerts.add(new Alert(
                        "CRITICAL",
                        "Credential Access / Brute Force",
                        "Phát hiện tấn công dò mật khẩu (Brute Force) trên luồng " + flow,
                        "Địa chỉ nguồn liên tục khởi tạo phiên kết nối hoặc gửi yêu cầu xác thực tới cùng một cổng dịch vụ.",
                        evidence,
                        "Kích hoạt Fail2Ban / khóa tài khoản tạm thời sau nhiều lần sai, áp dụng xác thực khóa công khai (SSH Key) hoặc MFA."
                ));
            }
        }
        return alerts;
    }

    private boolean isAuthAttempt(Packet p) {
        if (p.getDstPort() == null || !AUTH_PORTS.contains(p.getDstPort())) {
            return false;
        }
        boolean isSynStart = "S".equals(p.getFlags());
        boolean isHttpLoginPost = "POST".equalsIgnoreCase(p.getHttpMethod())
                && p.getHttpPath() != null
                && (p.getHttpPath().toLowerCase().contains("login") || p.getHttpPath().toLowerCase().contains("auth"));
        return isSynStart || isHttpLoginPost;
    }
}