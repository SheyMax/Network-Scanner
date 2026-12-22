from scapy.all import IP, ICMP, sr

def icmp_discover(ip, timeout):

    request = ICMP(type=8) # type 8 -> ICMP echo request
    packet = IP(dst=ip) / request

    answered, unanswered = sr(packet, timeout=timeout, verbose=0)

    detected = {}
    undetected = {}

    for sent, received in answered:
        target = sent[IP].dst

        if received[IP].src == target: # Any answer from the target (echo reply or ICMP error) proves it is up
            detected[target] = {"protocol" : "ICMP"}
        else: # Answer from a router (ICMP error)
            undetected[target] = {"protocol" : "ICMP"}

    for result in unanswered:
        undetected[result[IP].dst] = {"protocol" : "ICMP"}

    return (detected, undetected)