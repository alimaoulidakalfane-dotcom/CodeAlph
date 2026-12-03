# CodeAlpha_NetworkSniffer

Basic network sniffer in Python with Scapy (CodeAlpha Cyber Security Internship, Task 1).

## Features
- Live packet capture
- Source/destination IPs, protocols, ports, services (HTTP, HTTPS, DNS...)
- Packet structure by layers (-v)
- Payload preview and DNS query detection
- Summary of top protocols, IPs and conversations
- Export to .pcap (Wireshark)

## Requirements (Windows)
- Python 3
- Npcap (WinPcap API-compatible mode)
- Scapy: `python -m pip install scapy`

## Usage (run as Administrator)
```
python network_sniffer.py -c 20 -v
python network_sniffer.py -c 0 -f "tcp port 443"
python network_sniffer.py -c 50 -o capture.pcap
```

## Disclaimer
For educational use only, on networks you own or are authorized to monitor.