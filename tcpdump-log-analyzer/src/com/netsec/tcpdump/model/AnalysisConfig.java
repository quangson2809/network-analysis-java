package com.netsec.tcpdump.model;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;

public class AnalysisConfig {
    public static final String DEFAULT_LOG_FILE = "tcpdump_traffic_sample.log";
    public static final String DEFAULT_JSON_FILE = "security_analysis_report.json";
    private static final int DEFAULT_DDOS_PACKET_THRESHOLD = 30;

    private final Path inputFile;
    private final Path outputJsonFile;
    private final LocalDate baseDate;
    private final int windowSeconds;
    private final int synThreshold;
    private final int icmpThreshold;
    private final int scanThreshold;
    private final int dnsThreshold;
    private final int bruteForceThreshold;
    private final int ddosThreshold;
    private final int ddosPacketThreshold;
    private final int macFloodThreshold;
    private final int mitmConflictThreshold;

    public AnalysisConfig(Path inputFile, Path outputJsonFile, LocalDate baseDate,
                          int windowSeconds, int synThreshold, int icmpThreshold,
                          int scanThreshold, int dnsThreshold, int bruteForceThreshold,
                          int ddosThreshold) {
        this(inputFile, outputJsonFile, baseDate, windowSeconds, synThreshold, icmpThreshold,
             scanThreshold, dnsThreshold, bruteForceThreshold, ddosThreshold,
             DEFAULT_DDOS_PACKET_THRESHOLD);
    }

    public AnalysisConfig(Path inputFile, Path outputJsonFile, LocalDate baseDate,
                          int windowSeconds, int synThreshold, int icmpThreshold,
                          int scanThreshold, int dnsThreshold, int bruteForceThreshold,
                          int ddosThreshold, int ddosPacketThreshold) {
        this(inputFile, outputJsonFile, baseDate, windowSeconds, synThreshold, icmpThreshold,
            scanThreshold, dnsThreshold, bruteForceThreshold, ddosThreshold, ddosPacketThreshold, 20, 2);
    }

    public AnalysisConfig(Path inputFile, Path outputJsonFile, LocalDate baseDate,
                          int windowSeconds, int synThreshold, int icmpThreshold,
                          int scanThreshold, int dnsThreshold, int bruteForceThreshold,
                          int ddosThreshold, int ddosPacketThreshold,
                          int macFloodThreshold, int mitmConflictThreshold) {
        this.inputFile = inputFile;
        this.outputJsonFile = outputJsonFile;
        this.baseDate = baseDate;
        this.windowSeconds = positive("windowSeconds", windowSeconds);
        this.synThreshold = positive("synThreshold", synThreshold);
        this.icmpThreshold = positive("icmpThreshold", icmpThreshold);
        this.scanThreshold = positive("scanThreshold", scanThreshold);
        this.dnsThreshold = positive("dnsThreshold", dnsThreshold);
        this.bruteForceThreshold = positive("bruteForceThreshold", bruteForceThreshold);
        this.ddosThreshold = positive("ddosThreshold", ddosThreshold);
        this.ddosPacketThreshold = positive("ddosPacketThreshold", ddosPacketThreshold);
        this.macFloodThreshold = positive("macFloodThreshold", macFloodThreshold);
        if (mitmConflictThreshold < 2) throw new IllegalArgumentException("mitmConflictThreshold phải từ 2 trở lên.");
        this.mitmConflictThreshold = mitmConflictThreshold;
    }

    private static int positive(String name, int value) {
        if (value < 1) {
            throw new IllegalArgumentException(name + " phải lớn hơn 0.");
        }
        return value;
    }

    public static AnalysisConfig parseArgs(String[] args) {
        String logFile = DEFAULT_LOG_FILE;
        String jsonFile = DEFAULT_JSON_FILE;
        LocalDate baseDate = LocalDate.now();
        int windowSeconds = 60;
        int synThreshold = 20;
        int icmpThreshold = 15;
        int scanThreshold = 8;
        int dnsThreshold = 20;
        int bruteForceThreshold = 5;
        int ddosThreshold = 6;
        int ddosPacketThreshold = DEFAULT_DDOS_PACKET_THRESHOLD;
        int macFloodThreshold = 20;
        int mitmConflictThreshold = 2;
        boolean inputProvided = false;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "--json" -> jsonFile = requireValue(args, ++i, arg);
                case "--date" -> baseDate = LocalDate.parse(requireValue(args, ++i, arg));
                case "--window" -> windowSeconds = Integer.parseInt(requireValue(args, ++i, arg));
                case "--syn-threshold" -> synThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                case "--icmp-threshold" -> icmpThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                case "--scan-threshold" -> scanThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                case "--dns-threshold" -> dnsThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                case "--brute-force-threshold" -> bruteForceThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                case "--ddos-threshold" -> ddosThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                case "--ddos-packet-threshold" -> ddosPacketThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                case "--mac-flood-threshold" -> macFloodThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                case "--mitm-conflict-threshold" -> mitmConflictThreshold = Integer.parseInt(requireValue(args, ++i, arg));
                default -> {
                    if (arg.startsWith("--")) {
                        throw new IllegalArgumentException("Tham số không được hỗ trợ: " + arg);
                    }
                    if (inputProvided) {
                        throw new IllegalArgumentException("Chỉ chấp nhận một file log đầu vào.");
                    }
                    logFile = arg;
                    inputProvided = true;
                }
            }
        }

        return new AnalysisConfig(Paths.get(logFile), Paths.get(jsonFile), baseDate,
            windowSeconds, synThreshold, icmpThreshold, scanThreshold, dnsThreshold,
            bruteForceThreshold, ddosThreshold, ddosPacketThreshold, macFloodThreshold, mitmConflictThreshold);
    }

    private static String requireValue(String[] args, int index, String option) {
        if (index >= args.length || args[index].startsWith("--")) {
            throw new IllegalArgumentException("Thiếu giá trị cho tham số " + option);
        }
        return args[index];
    }

    public Path getInputFile() { return inputFile; }
    public Path getOutputJsonFile() { return outputJsonFile; }
    public LocalDate getBaseDate() { return baseDate; }
    public int getWindowSeconds() { return windowSeconds; }
    public int getSynThreshold() { return synThreshold; }
    public int getIcmpThreshold() { return icmpThreshold; }
    public int getScanThreshold() { return scanThreshold; }
    public int getDnsThreshold() { return dnsThreshold; }
    public int getBruteForceThreshold() { return bruteForceThreshold; }
    public int getDdosThreshold() { return ddosThreshold; }
    public int getDdosPacketThreshold() { return ddosPacketThreshold; }
    public int getMacFloodThreshold() { return macFloodThreshold; }
    public int getMitmConflictThreshold() { return mitmConflictThreshold; }
}
