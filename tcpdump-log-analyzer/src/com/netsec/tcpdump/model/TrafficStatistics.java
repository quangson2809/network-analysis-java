package com.netsec.tcpdump.model;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public class TrafficStatistics {
    private final int parsedPackets;
    private final int ignoredNonEmptyLines;
    private final List<Integer> ignoredLineNumbers;
    private final LocalDateTime timeStart;
    private final LocalDateTime timeEnd;
    private final Map<String, Long> topSources;
    private final Map<String, Long> topDestinations;
    private final Map<Integer, Long> destinationPorts;
    private final Map<String, Long> tcpFlags;
    private final Map<String, Long> dnsQueries;
    private final List<HostConversation> conversations;

    public TrafficStatistics(int parsedPackets, int ignoredNonEmptyLines,
                             List<Integer> ignoredLineNumbers,
                             LocalDateTime timeStart, LocalDateTime timeEnd,
                             Map<String, Long> topSources, Map<String, Long> topDestinations,
                             Map<Integer, Long> destinationPorts, Map<String, Long> tcpFlags,
                             Map<String, Long> dnsQueries) {
        this(parsedPackets, ignoredNonEmptyLines, ignoredLineNumbers, timeStart, timeEnd,
             topSources, topDestinations, destinationPorts, tcpFlags, dnsQueries,
             Collections.emptyList());
    }

    public TrafficStatistics(int parsedPackets, int ignoredNonEmptyLines,
                             List<Integer> ignoredLineNumbers,
                             LocalDateTime timeStart, LocalDateTime timeEnd,
                             Map<String, Long> topSources, Map<String, Long> topDestinations,
                             Map<Integer, Long> destinationPorts, Map<String, Long> tcpFlags,
                             Map<String, Long> dnsQueries,
                             List<HostConversation> conversations) {
        this.parsedPackets = parsedPackets;
        this.ignoredNonEmptyLines = ignoredNonEmptyLines;
        this.ignoredLineNumbers = ignoredLineNumbers;
        this.timeStart = timeStart;
        this.timeEnd = timeEnd;
        this.topSources = topSources;
        this.topDestinations = topDestinations;
        this.destinationPorts = destinationPorts;
        this.tcpFlags = tcpFlags;
        this.dnsQueries = dnsQueries;
        this.conversations = Collections.unmodifiableList(conversations);
    }

    public int getParsedPackets() { return parsedPackets; }
    public int getIgnoredNonEmptyLines() { return ignoredNonEmptyLines; }
    public List<Integer> getIgnoredLineNumbers() { return ignoredLineNumbers; }
    public LocalDateTime getTimeStart() { return timeStart; }
    public LocalDateTime getTimeEnd() { return timeEnd; }
    public Map<String, Long> getTopSources() { return topSources; }
    public Map<String, Long> getTopDestinations() { return topDestinations; }
    public Map<Integer, Long> getDestinationPorts() { return destinationPorts; }
    public Map<String, Long> getTcpFlags() { return tcpFlags; }
    public Map<String, Long> getDnsQueries() { return dnsQueries; }
    public List<HostConversation> getConversations() { return conversations; }
}
