package com.netsec.tcpdump.model;

import java.util.Collections;
import java.util.List;

public class Alert {
    private final String severity;
    private final String category;
    private final String title;
    private final String description;
    private final List<String> evidence;
    private final String recommendation;

    public Alert(String severity, String category, String title,
                 String description, List<String> evidence, String recommendation) {
        this.severity = severity;
        this.category = category;
        this.title = title;
        this.description = description;
        this.evidence = Collections.unmodifiableList(evidence);
        this.recommendation = recommendation;
    }

    public String getSeverity() { return severity; }
    public String getCategory() { return category; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public List<String> getEvidence() { return evidence; }
    public String getRecommendation() { return recommendation; }
}
