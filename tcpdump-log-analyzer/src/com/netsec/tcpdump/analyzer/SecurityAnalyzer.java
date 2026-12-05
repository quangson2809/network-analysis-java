package com.netsec.tcpdump.analyzer;

import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.AnalysisConfig;
import com.netsec.tcpdump.model.Packet;

import java.util.ArrayList;
import java.util.List;

public class SecurityAnalyzer {
    private final List<SecurityRule> rules;

    public SecurityAnalyzer(AnalysisConfig config) {
        this.rules = List.of(
            new SynFloodRule(config.getWindowSeconds(), config.getSynThreshold()),
            new IcmpFloodRule(config.getWindowSeconds(), config.getIcmpThreshold()),
            new PortScanRule(config.getWindowSeconds(), config.getScanThreshold()),
            new DnsTunnelingRule(config.getWindowSeconds(), config.getDnsThreshold()),
            new BruteForceRule(config.getWindowSeconds(), config.getBruteForceThreshold()),
            new DdosRule(config.getWindowSeconds(), config.getDdosPacketThreshold(),
                config.getDdosThreshold()),
            new MacFloodingRule(config.getMacFloodThreshold()),
            new MitmDetectionRule(config.getMitmConflictThreshold())
        );
    }

    public List<Alert> analyze(List<Packet> packets) {
        List<Alert> alerts = new ArrayList<>();
        for (SecurityRule rule : rules) alerts.addAll(rule.evaluate(packets));
        return List.copyOf(alerts);
    }
}
