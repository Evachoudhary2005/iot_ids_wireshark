# SentinelNet IDS: Real-Time Intrusion Detection System Dashboard

**SentinelNet IDS** is a premium, production-grade cybersecurity web application designed to monitor, capture, and analyze local area network (LAN) traffic in real time. It is built as a complete security operations center (SOC) dashboard, utilizing **Python, Flask, Socket.IO (WebSockets), Scapy, and SQLite** for persistent auditing. 

SentinelNet supports **dual-engine packet capture**:
1. **Live Interface Sniffing**: Uses `scapy` to capture raw ethernet frames, IP, TCP, UDP, and ICMP packets directly from any network interface on the host machine.
2. **High-Fidelity Traffic Simulator**: A fully integrated, real-time traffic generator that simulates normal network background flows and executes complex cyber threat scenarios (SYN Flood, Port Scan, ICMP Flood, Brute Force Authentication, Metasploit C2 connection) at the press of a button. This allows immediate testing and visuals out of the box without requiring administrator privileges or Npcap installations on Windows.

---

## Key Features

- **Obsidian Cybersecurity Dashboard**: An elegant dark theme with HSL-tailored colors, glassmorphic cards (`backdrop-filter`), glowing alert timelines, and fully responsive CSS layouts.
- **Real-Time WebSockets Engine**: Leverages `Flask-SocketIO` to push raw packet frames and security alerts instantly to connected browsers without reloading.
- **Intrusion Detection Core (IDS)**:
  - **SYN Flood Detection**: Detects rapid TCP SYN packet bursts from a single source IP inside a 1-second sliding window.
  - **Port Scan Discovery**: Audits multiple destination ports queried by a single source host inside a 2-second window.
  - **ICMP Ping Flood**: Identifies high-frequency echo-request packets.
  - **C2 Suspicious IP Detection**: Cross-references source/destination packets against an IP Blacklist.
  - **Brute Force Detection**: Captures high-frequency auth/login failure payloads.
- **Interactive Analytics Panels**: Custom Chart.js integrations mapping data throughput (packets/min), protocol distributions (TCP vs UDP vs ICMP), and threat severity ratings.
- **Auditor Logging & Actions**:
  - Filterable security ledger table with searching, type, and severity queries.
  - One-click CSV log exporter for auditing.
  - Safe double-confirmation database purge actions.
- **Daemon SMTP Email Alerting**: Automatically triggers thread-safe SMTP warnings to system administrators upon `HIGH` or `CRITICAL` threat detections.

---

## Project Directory Structure

```
sentinel_ids/
├── app.py                  # Main Flask Web App, WebSockets, REST APIs, SMTP Alerting
├── database.py             # SQLite thread-safe DB, schema queries, metrics aggregations
├── sniffer.py              # IDS Detection Rules Engine, Live Scapy Sniffer, Simulator Thread
├── requirements.txt        # Python package dependencies
├── README.md               # Setup Guide, Tutorials, and Architecture Manuals
├── templates/
│   ├── base.html           # Layout with Bootstrap, Google Fonts, and Sidebar
│   ├── login.html          # Administrator login portal
│   ├── dashboard.html      # Real-time traffic, threat timeline, and Chart.js panels
│   ├── alerts.html         # Auditable threat database with search/filters & CSV export
│   └── settings.html       # Interfaces selector, rule thresholds, SMTP, and simulator
└── static/
    ├── css/
    │   └── style.css       # Obsidian Cyberpunk design system, glows, and animations
    └── js/
        └── dashboard.js    # Socket.IO connection, Chart.js managers, AJAX API triggers
```

---

## Windows System Requirements & Prerequisites

To run SentinelNet IDS in **Live Packet Sniffing Mode** (monitoring real physical network traffic on your Wi-Fi or Ethernet card), the host machine must meet the following:

1. **Npcap or WinPcap**: Must be installed on the machine so Python can capture low-level raw network sockets.
   - Download Npcap from the official Wireshark repository: [https://npcap.com/#download](https://npcap.com/#download)
   - Ensure the option **"Install Npcap in WinPcap API-compatible Mode"** is checked during installation.
2. **Administrator Privileges**: You must open your Command Prompt (or PowerShell) as **Administrator** to run `app.py` in live mode.

> [!NOTE]
> If you do **not** have administrator privileges or Npcap installed, do not worry! SentinelNet is configured to boot in **Simulation Mode** by default. It will run flawlessly, enabling you to showcase all real-time graphs, logging engines, and alerts instantly using the **Threat Simulator**.

---

## Installation & Setup Guide

Follow these steps to configure and run the application locally on Windows:

### Step 1: Create a Virtual Environment
Open a terminal in the root of the project directory `C:\Users\VIRDI\.gemini\antigravity\scratch\sentinel_ids` and run:
```bash
# Initialize Python virtual environment
python -m venv venv

# Activate virtual environment
venv\Scripts\activate
```

### Step 2: Install Required Dependencies
With the virtual environment active, install all required libraries using `pip`:
```bash
pip install -r requirements.txt
```
*(Note: If the install of `eventlet` fails on your particular version of Windows C++ compilers, Flask-SocketIO will automatically fall back to standard Python multithreading, ensuring complete operational stability.)*

### Step 3: Initialize and Run the Web Server
Launch the Flask application:
```bash
# Run server
python app.py
```

Upon successful boot, you will see console outputs confirming SQLite initialization, Sniffer Thread startups, and the Flask server hosting details:
```text
[DB] SQLite database initialized successfully.
[Engine] Core engine rebooted successfully.
[Engine] Traffic Simulator successfully started.
[Traffic Logger] Background DB Stats Logger started.
[Flask] Booting application server on http://localhost:5000
```

---

## Step-by-Step User Tutorial & Demo Guide

Showcase SentinelNet IDS's capabilities like a seasoned network security engineer:

### 1. Log in to the Security Gateway
1. Navigate to [http://localhost:5000](http://localhost:5000) in your web browser.
2. You will be greeted by the premium obsidian glassmorphic Security Gateway.
3. Authenticate using the system administrator default credentials:
   - **Administrator Account**: `admin`
   - **Security Keyphrase**: `admin123`
4. Click **Authenticate Credentials**.

### 2. Monitor Live Network Background
1. Once authenticated, you will arrive at the **Security Operations Center**.
2. If `Simulator Mode` is active (default), you will immediately watch standard network background packets (TCP queries, UDP DNS queries, ICMP pings) stream across the **Live Network Packet Stream** in real-time.
3. Observe how each protocol is beautifully badged and formatted.
4. Watch the total packets counters, throughput timelines, and protocol distributions update dynamically in the background.

### 3. Inject Cyber Attacks via the Simulator
1. Go to the **Configurations** tab in the sidebar.
2. Under **Threat Simulator Command Panel**, you will find 5 interactive attack triggers.
3. Click the **SYN Flood** button. Inside the backend, the simulator will inject a rapid burst of 40 TCP SYN packets targeting port 80.
4. Switch back to the **Dashboard** (or look at the persistent threats feed). You will hear a warning sound cue, and a flashing, bright red `CRITICAL` alert card will emerge on the timeline detailing the SYN Flood intrusion, source IP, and severity.
5. Try triggering the **Port Scan** and **ICMP Flood** buttons. Watch the real-time parsing engine flag the attacks instantly, recording the events inside the SQLite database.

### 4. Audit, Search, and Export Logs
1. Click the **Threats Log** tab in the sidebar navigation.
2. Here, you will see a unified, tabular history of all security alarms.
3. Use the search input to filter threats (e.g., search `192.168.99` or look for specific attack keywords).
4. Use the **Intrusion Scenario** and **Severity** drop-downs to filter data dynamically.
5. Click the **Export Logs to CSV** button to download a generated, structured `.csv` spreadsheet file, ready for import into SIEM engines or compliance report submissions.

### 5. Transition to Live Interface Monitoring
1. Secure Npcap on your Windows machine and open your terminal as Administrator.
2. Navigate to the **Configurations** tab.
3. Under **IDS Rule Thresholds**, you can fine-tune rule rate limits (packets/sec) for SYN, Port Scan, and ICMP alerts.
4. Select your active Wi-Fi or Ethernet card interface from the dropdown list.
5. Toggle the **Simulator Traffic Source Mode** switch to **OFF**.
6. Click **Save Configurations**. The backend will reboot the engine, attach Scapy directly to your live interface, and begin real-time analysis of your actual network card's traffic!

### 6. SMTP Email Alert Alerts System Setup
1. Open the **Configurations** page.
2. Toggle **Dispatch SMTP warnings** to ON.
3. Enter your SMTP gateway credentials (e.g., Gmail's SMTP server `smtp.gmail.com` with Port `587`, using a custom App Password in the secret password field).
4. Enter the recipient administrator email.
5. Click **Save Configurations**. Now, any future `HIGH` or `CRITICAL` intrusion alerts will trigger automated, background daemon threads that dispatch structured alert emails directly to your administrator inbox!
