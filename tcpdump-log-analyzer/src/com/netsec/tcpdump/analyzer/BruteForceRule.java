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
    private static final Set<Integer> AUTH_PORTS =
        Set.of(21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080);

    private final int windowSeconds;
    private final int threshold;

    public BruteForceRule(int windowSeconds, int threshold) {
        this.windowSeconds = windowSeconds;
        this.threshold = threshold;
    }

    @Override
    public List<Alert> evaluate(List<Packet> packets) {
        Map<String, List<Packet>> attemptsByPair = orderedPackets(packets).stream()
            .filter(this::isAuthAttempt)
            .collect(Collectors.groupingBy(packet ->
                packet.getSrcHost() + " -> " + packet.getFormattedDestination(),
                LinkedHashMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<Packet>> entry : attemptsByPair.entrySet()) {
            List<Packet> attempts = entry.getValue();
            int maxBurst = 0;
            int bestLeft = 0;
            int bestRight = -1;
            int left = 0;

            for (int right = 0; right < attempts.size(); right++) {
                while (left < right && Duration.between(
                    attempts.get(left).getTimestamp(), attempts.get(right).getTimestamp()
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
                List<Packet> window = attempts.subList(bestLeft, bestRight + 1);
                List<String> evidence = new ArrayList<>();
                evidence.add("Số lần thử kết nối/xác thực trong " + windowSeconds + "s: "
                    + maxBurst + " (ngưỡng: " + threshold + ")");
                for (Packet packet : window) evidence.add(formatPacketEvidence(packet));

                alerts.add(new Alert("CRITICAL", "Credential Access / Brute Force",
                    "Phát hiện tấn công dò mật khẩu (Brute Force) trên luồng " + entry.getKey(),
                    "Địa chỉ nguồn liên tục khởi tạo phiên kết nối hoặc gửi yêu cầu xác thực tới cùng một cổng dịch vụ.",
                    evidence,
                    "Kích hoạt Fail2Ban/khóa tài khoản tạm thời sau nhiều lần sai; áp dụng SSH Key hoặc MFA."));
            }
        }
        return alerts;
    }

    private boolean isAuthAttempt(Packet packet) {
        if (packet.getDstPort() == null || !AUTH_PORTS.contains(packet.getDstPort())) return false;
        boolean synStart = "S".equals(packet.getFlags());
        boolean httpLoginPost = "POST".equalsIgnoreCase(packet.getHttpMethod())
            && packet.getHttpPath() != null
            && (packet.getHttpPath().toLowerCase().contains("login")
                || packet.getHttpPath().toLowerCase().contains("auth"));
        return synStart || httpLoginPost;
    }
}
