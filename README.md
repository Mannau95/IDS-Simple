# 🛡️ Simple IDS with Scapy

A lightweight Intrusion Detection System written in Python using Scapy for network traffic analysis.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Scapy](https://img.shields.io/badge/Scapy-2.4%2B-orange)
LICENSE

## ✨ Features

- ✅ **Real-time traffic analysis** on any network interface
- ✅ **PCAP file analysis** for offline investigation
- ✅ **Multiple attack detections**:
  - SYN Flood attacks
  - Port scanning
  - ICMP/Ping Flood
  - Suspicious port connections
  - ARP spoofing
- ✅ **Customizable rules** via JSON configuration
- ✅ **Color-coded alerts** for easy monitoring
- ✅ **Comprehensive logging** (alerts.log, ids.log, reports)

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/Mannau95/IDS-Simple.git
cd IDS-Simple

# Create virtual environment
python3 -m venv env
source env/bin/activate  # On Windows: env\Scripts\activate

# Install dependencies
pip install -r requirements.txt
