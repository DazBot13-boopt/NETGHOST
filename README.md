# NETGHOST — Network Forensics Analyzer

> **Educational project** — Academic thesis defense (soutenance). Network traffic analysis and forensics tool.

## Features

- **PCAP Parsing**: Read and analyze packet capture files
- **Protocol Analysis**: TCP, UDP, HTTP, DNS, ICMP, ARP dissection
- **Traffic Statistics**: Bandwidth, top talkers, protocol distribution
- **Anomaly Detection**: Port scan detection, DNS tunneling detection, beaconing detection
- **Timeline Reconstruction**: Chronological connection timeline
- **Report Generation**: HTML forensics reports with visualizations
- **Web Dashboard**: Interactive analysis interface

## Tech Stack

- Python 3.11+
- Scapy (packet parsing)
- Flask (web dashboard)
- Matplotlib (visualizations)

## Installation

```bash
cd NETGHOST
pip install -r requirements.txt
```

## Usage

```bash
# Start the web dashboard
python app.py

# Open: http://localhost:9090

# CLI Analysis
python -m analyzer.engine --pcap capture.pcap --report html
```

## Project Structure

```
NETGHOST/
├── app.py                 # Flask web dashboard
├── analyzer/
│   ├── engine.py          # Core PCAP analysis engine
│   ├── protocols.py       # Protocol dissectors
│   ├── anomaly.py         # Anomaly detection algorithms
│   ├── timeline.py        # Connection timeline builder
│   └── stats.py           # Traffic statistics
├── samples/
│   └── generate_sample.py # Generate sample PCAP for testing
├── reports/               # Generated reports
├── requirements.txt
└── README.md
```

## Forensic Concepts Demonstrated

1. **Packet Dissection**: Breaking down network packets layer by layer
2. **Flow Reconstruction**: Reassembling TCP sessions
3. **Anomaly Detection**: Identifying suspicious patterns (port scans, beaconing, tunneling)
4. **Traffic Profiling**: Statistical analysis of network behavior
5. **Timeline Analysis**: Reconstructing events chronologically

## License

MIT — Educational use only.
