# Advanced Network Traffic Analyzer – Mini IDS

## Overview
Advanced Network Traffic Analyzer is a Python-based Mini Intrusion Detection System (IDS) that captures and analyzes network packets in real time. The application provides protocol-based traffic monitoring, alert generation, packet statistics, and graphical visualizations through an interactive GUI.

## Features
- Real-time packet capture and analysis
- Support for Wi-Fi, Ethernet, and Loopback interfaces
- Protocol filtering (TCP, UDP, ICMP, etc.)
- Traffic search and monitoring
- Packet statistics and packets-per-second (PPS) tracking
- Basic intrusion and suspicious activity detection
- Alert generation and logging
- Protocol distribution visualization
- Real-time traffic analytics dashboard
- Export traffic data and alerts to CSV files
- User-friendly graphical interface

## Technologies Used
- Python
- Scapy
- Tkinter
- Pandas
- Matplotlib
- NumPy

## Project Structure

CN_mini_project/
│
├── main_gui.py
├── requirements.txt
├── alerts.csv
├── packets.csv
├── README.md
│
├── Packet Capture Module
├── Protocol Analysis Module
├── Alert Detection Module
├── Data Export Module
└── Visualization Dashboard

## Installation

Clone the repository:

```bash
git clone https://github.com/<your-username>/CN_mini_project.git
cd CN_mini_project
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
python main_gui.py
```

## How It Works

1. Select a network interface (Wi-Fi, Ethernet, or Loopback).
2. Start packet capture.
3. Monitor incoming traffic in real time.
4. Analyze protocols and packet statistics.
5. Detect suspicious network activities.
6. View protocol distribution and traffic graphs.
7. Export captured data and alerts to CSV files.

## Results
The system provides real-time network monitoring, protocol analysis, alert generation, and traffic visualization, helping users understand network behavior and basic intrusion detection concepts.

## Future Enhancements
- Machine Learning-based anomaly detection
- Advanced IDS rules
- Geo-location tracking
- Real-time threat intelligence integration
- Web-based dashboard

## Author
Amit Kumar
B.Tech CSE
