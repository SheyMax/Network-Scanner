from scapy.all import IP, TCP, sr1, Raw, send

def http_banner_grabbing(port, ip, timeout):

    request = TCP(dport=port, flags="S")
    packet = IP(dst=ip) / request
    answer = sr1(packet, timeout=timeout, verbose=0)

    if answer is None or not answer.haslayer(TCP):
        return {"protocol" : "unknown", "server" : "unknown"}
    if answer[TCP].flags == "SA":
        request = TCP(dport=answer[TCP].sport, sport=answer[TCP].dport, seq=answer[TCP].ack, ack=answer[TCP].seq+1, flags="A")
        packet = IP(dst=ip) / request
        send(packet, timeout=timeout, verbose=0)
    else:
        request = TCP(dport=answer[TCP].sport, sport=answer[TCP].dport, seq=answer[TCP].ack, ack=answer[TCP].seq+1, flags="R")
        packet = IP(dst=ip) / request
        send(packet, timeout=timeout, verbose=0)
        return {"protocol" : "unknown", "server" : "unknown"}

    http_request = "HEAD / HTTP/1.1\r\n" + "Host: " + ip + "\r\nConnection: close\r\n\r\n"
    request = TCP(dport=answer[TCP].sport, sport=answer[TCP].dport, seq=answer[TCP].ack, ack=answer[TCP].seq+1, flags="PA") / http_request
    packet = IP(dst=ip) / request
    answer = sr1(packet, timeout=timeout, verbose=0)

    if answer is not None and answer.haslayer(Raw):
        result = answer[Raw].load.decode().split("\r\n")
        protocol = result[0].split()[0]
        for i in result:
            if "Server" in i:
                server = i.split(":", 1)[1].strip()
                return {"protocol" : protocol, "server" : server}
        return {"protocol" : protocol, "server" : "unknown"}

    return {"protocol" : "unknown", "server" : "unknown"}