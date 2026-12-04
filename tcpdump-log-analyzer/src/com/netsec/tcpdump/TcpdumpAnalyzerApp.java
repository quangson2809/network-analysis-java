package com.netsec.tcpdump;

import com.netsec.tcpdump.analyzer.SecurityAnalyzer;
import com.netsec.tcpdump.analyzer.TrafficStatisticsBuilder;
import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.AnalysisConfig;
import com.netsec.tcpdump.model.TrafficStatistics;
import com.netsec.tcpdump.parser.TcpdumpLogParser;
import com.netsec.tcpdump.report.ConsoleReportPrinter;
import com.netsec.tcpdump.report.JsonReportWriter;

import java.nio.file.Files;
import java.util.List;

public class TcpdumpAnalyzerApp {
    public static void main(String[] args) {
        try {
            AnalysisConfig config = AnalysisConfig.parseArgs(args);
            if (!Files.isRegularFile(config.getInputFile())) {
                throw new IllegalArgumentException("Không tìm thấy file log: " + config.getInputFile());
            }

            TcpdumpLogParser.ParseResult parseResult =
                new TcpdumpLogParser().parseFile(config.getInputFile(), config.getBaseDate());
            TrafficStatistics statistics = new TrafficStatisticsBuilder()
                .build(parseResult.getPackets(), parseResult.getIgnoredLineNumbers());
            List<Alert> alerts = new SecurityAnalyzer(config).analyze(parseResult.getPackets());

            new JsonReportWriter().write(config, statistics, alerts, parseResult.getPackets());
            new ConsoleReportPrinter().print(config, statistics, alerts, parseResult.getPackets());
        } catch (Exception exception) {
            System.err.println("Đã xảy ra lỗi khi phân tích log: " + exception.getMessage());
            System.exit(1);
        }
    }
}
