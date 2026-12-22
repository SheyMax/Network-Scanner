from scapy.all import TCP, IP, ICMP, sr1

def fin_scan(port, ip, timeout):

    request = TCP(dport=port, flags="F")
    packet = IP(dst=ip) / request
    answer = sr1(packet, timeout=timeout, verbose=0)

    if answer is None:
        return {port : "opened|filtered"}

    if answer.haslayer(ICMP): # Checked first because an ICMP error has no TCP layer
        return {port : "filtered"}

    if answer.haslayer(TCP) and (answer[TCP].flags == "R" or answer[TCP].flags == "RA"): # A closed port answers RST-ACK
        return {port : "closed"}

    return {port : "unknown"}