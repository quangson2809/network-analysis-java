package com.netsec.tcpdump.analyzer;
import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;
import java.util.*;
public class MacFloodingRule implements SecurityRule {
 private final int threshold;
 public MacFloodingRule(int threshold) { if(threshold<1) throw new IllegalArgumentException("threshold"); this.threshold=threshold; }
 public List<Alert> evaluate(List<Packet> packets) {
  Set<String> macs=new TreeSet<>(); List<String> evidence=new ArrayList<>();
  for(Packet p:orderedPackets(packets)) { String mac=p.getEthernetSourceMac(); if(mac!=null && macs.add(mac)) evidence.add("Line "+p.getLineNumber()+": source MAC "+mac); }
  if(macs.size()<threshold) return List.of();
  evidence.add(0,"Unique source MAC addresses: "+macs.size()+" (threshold: "+threshold+")");
  return List.of(new Alert("HIGH","MAC Flooding","Unusually high source-MAC diversity","Observed distinct source MAC count exceeds the configured threshold. This heuristic is not proof of CAM-table exhaustion.",evidence,"Verify endpoint inventory and switch CAM-table counters; review the capture point and duration."));
 }
}