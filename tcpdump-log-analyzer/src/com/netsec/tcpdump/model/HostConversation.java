package com.netsec.tcpdump.model;

public class HostConversation {
    private final String addressA;
    private final String addressB;
    private final int streamId;
    private final long packetsAToB;
    private final long packetsBToA;
    private final Long bytesAToB;
    private final Long bytesBToA;

    public HostConversation(String addressA, String addressB, int streamId,
                            long packetsAToB, long packetsBToA) {
        this(addressA, addressB, streamId, packetsAToB, packetsBToA, null, null);
    }

    public HostConversation(String addressA, String addressB, int streamId,
                            long packetsAToB, long packetsBToA,
                            Long bytesAToB, Long bytesBToA) {
        this.addressA = addressA;
        this.addressB = addressB;
        this.streamId = streamId;
        this.packetsAToB = packetsAToB;
        this.packetsBToA = packetsBToA;
        this.bytesAToB = bytesAToB;
        this.bytesBToA = bytesBToA;
    }

    public String getAddressA() { return addressA; }
    public String getAddressB() { return addressB; }
    public int getStreamId() { return streamId; }
    public long getPacketsAToB() { return packetsAToB; }
    public long getPacketsBToA() { return packetsBToA; }
    public Long getBytesAToB() { return bytesAToB; }
    public Long getBytesBToA() { return bytesBToA; }

    public long getTotalPackets() {
        return packetsAToB + packetsBToA;
    }

    public Long getTotalBytes() {
        return bytesAToB == null || bytesBToA == null ? null : bytesAToB + bytesBToA;
    }
}
