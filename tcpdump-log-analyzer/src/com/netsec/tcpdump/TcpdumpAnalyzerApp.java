package com.netsec.tcpdump;

import com.netsec.tcpdump.analyzer.SecurityAnalyzer;
import com.netsec.tcpdump.analyzer.TrafficStatisticsBuilder;
import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.AnalysisConfig;
import com.netsec.tcpdump.model.TrafficStatistics;
import com.netsec.tcpdump.parser.TcpdumpLogParser;
import com.netsec.tcpdump.report.ConsoleReportPrinter;
import com.netsec.tcpdump.report.JsonReportWriter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class TcpdumpAnalyzerApp {

    public static void main(String[] args) {
        try {
            args = new String[]{"C:\\Users\\ACER\\Downloads\\gemini-code-1796403465972.txt"};
            AnalysisConfig config = AnalysisConfig.parseArgs(args);


            if (!Files.exists(config.getInputFile())) {
                System.err.println("Lỗi: Không tìm thấy file log tại " + config.getInputFile());
                System.exit(1);
            }

            TcpdumpLogParser parser = new TcpdumpLogParser();
            TcpdumpLogParser.ParseResult parseResult = parser.parseFile(config.getInputFile(), config.getBaseDate());

            TrafficStatistics stats = new TrafficStatisticsBuilder()
                .build(parseResult.getPackets(), parseResult.getIgnoredLineNumbers());

            List<Alert> alerts = new SecurityAnalyzer(config).analyze(parseResult.getPackets());

            new JsonReportWriter().write(config, stats, alerts);
            new ConsoleReportPrinter().print(config, stats, alerts, parseResult.getPackets());

        } catch (Exception e) {
            System.err.println("Đã xảy ra lỗi khi phân tích log: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }


}
