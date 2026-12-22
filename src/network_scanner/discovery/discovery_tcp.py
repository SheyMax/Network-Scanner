from scapy.all import IP, TCP, sr, send

def tcp_syn_discovery(ip, timeout): 

        request = TCP(dport=80, flags="S") # flags="S" -> SYN
        packet = IP(dst=ip) / request

        detected = {}
        undetected = {}
        answered, unanswered = sr(packet, timeout=timeout, verbose=0)

        for sent, received in answered:
            target = sent[IP].dst

            if received[IP].src != target: # Answer from a router (ICMP error), not from the target
                undetected[target] = {"protocol" : "TCP SYN"}
                continue

            # Any answer from the target proves it is up: SYN-ACK (open port), RST-ACK (closed port) or ICMP error (firewall)
            detected[target] = {"protocol" : "TCP SYN"}

            if received.haslayer(TCP) and received[TCP].flags == "SA": # flags="SA" -> SYN-ACK
                request = TCP(sport=received[TCP].dport, dport=received[TCP].sport, flags="R", seq=received[TCP].ack) # flags="R" -> RST
                packet = IP(dst=target) / request
                send(packet, verbose=0)

        for result in unanswered:
            undetected[result[IP].dst] = {"protocol" : "TCP SYN"}

        return (detected, undetected)


def tcp_ack_discovery(ip, timeout):

    request = TCP(dport=80, flags="A") 
    packet = IP(dst=ip) / request

    detected = {}
    undetected = {}

    answered, unanswered = sr(packet, timeout=timeout, verbose=0)

    for sent, received in answered:
        target = sent[IP].dst

        if received[IP].src == target: # Any answer from the target (RST or ICMP error) proves it is up
            detected[target] = {"protocol" : "TCP ACK"}
        else: # Answer from a router (ICMP error)
            undetected[target] = {"protocol" : "TCP ACK"}

    for result in unanswered:
        undetected[result[IP].dst] = {"protocol" : "TCP ACK"}

    return (detected, undetected)