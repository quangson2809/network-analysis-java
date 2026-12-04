package com.netsec.tcpdump.model;

public class HostConversation {
    private final String addressA;
    private final String addressB;
    private final int streamId;
    private final long packetsAToB;
    private final long packetsBToA;

    public HostConversation(String addressA, String addressB, int streamId,
                            long packetsAToB, long packetsBToA) {
        this.addressA = addressA;
        this.addressB = addressB;
        this.streamId = streamId;
        this.packetsAToB = packetsAToB;
        this.packetsBToA = packetsBToA;
    }

    public String getAddressA() { return addressA; }
    public String getAddressB() { return addressB; }
    public int getStreamId() { return streamId; }
    public long getPacketsAToB() { return packetsAToB; }
    public long getPacketsBToA() { return packetsBToA; }

    public long getTotalPackets() {
        return packetsAToB + packetsBToA;
    }
}
