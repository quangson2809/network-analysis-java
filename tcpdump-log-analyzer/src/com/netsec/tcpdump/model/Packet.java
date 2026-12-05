package com.netsec.tcpdump.model;

import java.time.LocalDateTime;

public class Packet {
    private final int lineNumber;
    private final LocalDateTime timestamp;
    private final String rawTimestamp;
    private final String protocol;
    private final String transportProtocol;
    private final String srcHost;
    private final Integer srcPort;
    private final String dstHost;
    private final Integer dstPort;
    private final String flags;
    private final String tcpFlagMeaning;
    private final String dnsQuery;
    private final String httpMethod;
    private final String httpPath;
    private final String httpVersion;
    private final Long packetBytes;
    private final String rawLine;
    private final String ethernetSourceMac, ethernetDestinationMac, arpSenderMac, arpSenderIp, arpOperation;

    public Packet(int lineNumber, LocalDateTime timestamp, String protocol,
                  String srcHost, Integer srcPort, String dstHost, Integer dstPort,
                  String flags, String dnsQuery, String rawLine) {
        this(lineNumber, timestamp, timestamp != null ? timestamp.toLocalTime().toString() : "",
             protocol, srcHost, srcPort, dstHost, dstPort, flags, null, dnsQuery,
             null, null, null, null, null, rawLine);
    }

    public Packet(int lineNumber, LocalDateTime timestamp, String rawTimestamp, String protocol,
                  String srcHost, Integer srcPort, String dstHost, Integer dstPort,
                  String flags, String tcpFlagMeaning, String dnsQuery,
                  String httpMethod, String httpPath, String httpVersion, String rawLine) {
        this(lineNumber, timestamp, rawTimestamp, protocol, srcHost, srcPort, dstHost, dstPort,
             flags, tcpFlagMeaning, dnsQuery, httpMethod, httpPath, httpVersion, null, null, rawLine);
    }

    public Packet(int lineNumber, LocalDateTime timestamp, String rawTimestamp, String protocol,
                  String srcHost, Integer srcPort, String dstHost, Integer dstPort,
                  String flags, String tcpFlagMeaning, String dnsQuery,
                  String httpMethod, String httpPath, String httpVersion,
                  String transportProtocol, Long packetBytes, String rawLine) {
        this.lineNumber = lineNumber;
        this.timestamp = timestamp;
        this.rawTimestamp = rawTimestamp;
        this.protocol = protocol;
        this.transportProtocol = transportProtocol;
        this.srcHost = srcHost;
        this.srcPort = srcPort;
        this.dstHost = dstHost;
        this.dstPort = dstPort;
        this.flags = flags;
        this.tcpFlagMeaning = tcpFlagMeaning;
        this.dnsQuery = dnsQuery;
        this.httpMethod = httpMethod;
        this.httpPath = httpPath;
        this.httpVersion = httpVersion;
        this.packetBytes = packetBytes;
        this.rawLine = rawLine;
        java.util.regex.Matcher mac = java.util.regex.Pattern.compile("(?i)([0-9a-f]{2}(?::[0-9a-f]{2}){5})\\s+>\\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})").matcher(rawLine == null ? "" : rawLine);
        this.ethernetSourceMac = mac.find() ? mac.group(1).toLowerCase(java.util.Locale.ROOT) : null;
        this.ethernetDestinationMac = mac.find(0) ? mac.group(2).toLowerCase(java.util.Locale.ROOT) : null;
        java.util.regex.Matcher arp = java.util.regex.Pattern.compile("(?i)ARP,?\\s*Reply\\s+([0-9.]+)\\s+is-at\\s+([0-9a-f:]{17})").matcher(rawLine == null ? "" : rawLine);
        if (arp.find()) { this.arpSenderIp=arp.group(1); this.arpSenderMac=arp.group(2).toLowerCase(java.util.Locale.ROOT); this.arpOperation="REPLY"; }
        else { this.arpSenderIp=null; this.arpSenderMac=null; this.arpOperation=null; }
    }

    public int getLineNumber() { return lineNumber; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public String getRawTimestamp() { return rawTimestamp; }
    public String getProtocol() { return protocol; }
    public String getTransportProtocol() { return transportProtocol; }
    public String getSrcHost() { return srcHost; }
    public Integer getSrcPort() { return srcPort; }
    public String getDstHost() { return dstHost; }
    public Integer getDstPort() { return dstPort; }
    public String getFlags() { return flags; }
    public String getTcpFlagMeaning() { return tcpFlagMeaning; }
    public String getDnsQuery() { return dnsQuery; }
    public String getHttpMethod() { return httpMethod; }
    public String getHttpPath() { return httpPath; }
    public String getHttpVersion() { return httpVersion; }
    public Long getPacketBytes() { return packetBytes; }
    public String getRawLine() { return rawLine; }
    public String getEthernetSourceMac() { return ethernetSourceMac; }
    public String getEthernetDestinationMac() { return ethernetDestinationMac; }
    public String getArpSenderMac() { return arpSenderMac; }
    public String getArpSenderIp() { return arpSenderIp; }
    public String getArpOperation() { return arpOperation; }

    public String getFormattedSource() {
        return (srcPort != null) ? (srcHost + ":" + srcPort) : srcHost;
    }

    public String getFormattedDestination() {
        return (dstPort != null) ? (dstHost + ":" + dstPort) : dstHost;
    }
}
