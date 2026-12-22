from scapy.all import UDP, IP, sr

def udp_discovery(ip, timeout):

    request = UDP(dport=80)
    packet = IP(dst=ip) / request

    detected = {}
    undetected = {}

    answered, unanswered = sr(packet, timeout=timeout, verbose=0)

    for sent, received in answered:
        target = sent[IP].dst

        if received[IP].src == target: # Any answer from the target (UDP or ICMP port unreachable) proves it is up
            detected[target] = {"protocol" : "UDP"}
        else: # Answer from a router (ICMP error)
            undetected[target] = {"protocol" : "UDP"}

    for result in unanswered:
        undetected[result[IP].dst] = {"protocol" : "UDP"}

    return (detected, undetected)
