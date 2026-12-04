package com.netsec.tcpdump.model;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;

public class AnalysisConfig {
    public static final String DEFAULT_LOG_FILE = "tcpdump_traffic_sample.log";
    public static final String DEFAULT_JSON_FILE = "security_analysis_report.json";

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

    public AnalysisConfig(Path inputFile, Path outputJsonFile, LocalDate baseDate,
                          int windowSeconds, int synThreshold, int icmpThreshold,
                          int scanThreshold, int dnsThreshold, int bruteForceThreshold,int ddosThreshold) {
        this.inputFile = inputFile;
        this.outputJsonFile = outputJsonFile;
        this.baseDate = baseDate;
        this.windowSeconds = windowSeconds;
        this.synThreshold = synThreshold;
        this.icmpThreshold = icmpThreshold;
        this.scanThreshold = scanThreshold;
        this.dnsThreshold = dnsThreshold;
        this.bruteForceThreshold = bruteForceThreshold;
        this.ddosThreshold = ddosThreshold;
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

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "--json" -> {
                    if (i + 1 < args.length) jsonFile = args[++i];
                }
                case "--date" -> {
                    if (i + 1 < args.length) baseDate = LocalDate.parse(args[++i]);
                }
                case "--window" -> {
                    if (i + 1 < args.length) windowSeconds = Integer.parseInt(args[++i]);
                }
                case "--syn-threshold" -> {
                    if (i + 1 < args.length) synThreshold = Integer.parseInt(args[++i]);
                }
                case "--icmp-threshold" -> {
                    if (i + 1 < args.length) icmpThreshold = Integer.parseInt(args[++i]);
                }
                case "--scan-threshold" -> {
                    if (i + 1 < args.length) scanThreshold = Integer.parseInt(args[++i]);
                }
                case "--dns-threshold" -> {
                    if (i + 1 < args.length) dnsThreshold = Integer.parseInt(args[++i]);
                }
                case "--brute-force-threshold" -> {
                    if (i + 1 < args.length) bruteForceThreshold = Integer.parseInt(args[++i]);
                }
                default -> {
                    if (!arg.startsWith("--")) {
                        logFile = arg;
                    }
                }
            }
        }

        return new AnalysisConfig(
            Paths.get(logFile),
            Paths.get(jsonFile),
            baseDate,
            windowSeconds,
            synThreshold,
            icmpThreshold,
            scanThreshold,
            dnsThreshold,
            bruteForceThreshold,
            ddosThreshold
        );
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
}
