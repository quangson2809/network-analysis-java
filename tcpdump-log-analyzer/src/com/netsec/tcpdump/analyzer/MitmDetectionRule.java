package com.netsec.tcpdump.analyzer;
import com.netsec.tcpdump.model.Alert;
import com.netsec.tcpdump.model.Packet;
import java.util.*;
public class MitmDetectionRule implements SecurityRule {
 private final int threshold;
 public MitmDetectionRule(int threshold) { if(threshold<2) throw new IllegalArgumentException("threshold"); this.threshold=threshold; }
 public List<Alert> evaluate(List<Packet> packets) {
  Map<String,Set<String>> bindings=new TreeMap<>(); Map<String,List<String>> evidence=new TreeMap<>();
  for(Packet p:orderedPackets(packets)) { String ip=p.getArpSenderIp(), mac=p.getArpSenderMac(); if(ip==null||mac==null) continue;
   bindings.computeIfAbsent(ip,k->new TreeSet<>()).add(mac);
   evidence.computeIfAbsent(ip,k->new ArrayList<>()).add("Line "+p.getLineNumber()+": ARP "+p.getArpOperation()+" claims "+ip+" is-at "+mac);
  }
  List<Alert> alerts=new ArrayList<>();
  for(Map.Entry<String,Set<String>> e:bindings.entrySet()) if(e.getValue().size()>=threshold) {
   List<String> proof=new ArrayList<>(); proof.add("Conflicting ARP binding for "+e.getKey()+": "+e.getValue()); proof.addAll(evidence.get(e.getKey()));
   alerts.add(new Alert("HIGH","Possible MITM / ARP Spoofing","Conflicting IP-to-MAC mapping detected","One IP is advertised by multiple MAC addresses. This may indicate ARP spoofing and possible MITM, but legitimate proxy ARP or failover can produce similar evidence.",proof,"Verify the mapping against trusted inventory and inspect gateway ARP tables."));
  }
  return List.copyOf(alerts);
 }
}