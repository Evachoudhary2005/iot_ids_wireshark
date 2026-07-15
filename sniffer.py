import threading
import time
import random
from collections import defaultdict, deque
import traceback
from datetime import datetime
import subprocess
import os

# Import database utilities
from database import log_alert, log_traffic_stats, get_settings, get_setting

# Threading locks and controller variables
sniffer_thread = None
simulator_thread = None
stop_sniffer = False
stop_simulator = False
active_interface = "Default"

# Shared statistics accumulator for periodic DB writes
stats_lock = threading.Lock()
traffic_accumulator = {
    'packet_count': 0,
    'bytes_transferred': 0,
    'tcp_count': 0,
    'udp_count': 0,
    'icmp_count': 0
}

# Real-time callback assigned by app.py to emit events over socket.io
on_packet_received = None

# sliding window trackers for IDS detection (IP -> deque of timestamps)
syn_tracker = defaultdict(deque)
icmp_tracker = defaultdict(deque)
# Port scanner tracker: IP -> Dict[port, timestamp]
port_tracker = defaultdict(dict)
# Brute force login failure tracker: IP -> deque of timestamps
brute_force_tracker = defaultdict(deque)

# Simple blacklisted IPs for intrusion rules
IP_BLACKLIST = {"8.8.8.8", "198.51.100.42", "203.0.113.110", "45.227.254.10", "185.156.177.3"}

# Active attack injection queue for the simulator
active_simulator_attacks = deque()

def trigger_simulator_attack(attack_type):
    """Allows Flask to request an attack simulation burst from the frontend."""
    active_simulator_attacks.append(attack_type)
    print(f"[Simulator] Attack queued: {attack_type}")

def reset_detection_trackers():
    """Clear all sliding window histories."""
    global syn_tracker, icmp_tracker, port_tracker, brute_force_tracker
    syn_tracker.clear()
    icmp_tracker.clear()
    port_tracker.clear()
    brute_force_tracker.clear()

def check_ids_rules(packet):
    """
    Main Intrusion Detection System (IDS) rules engine.
    Analyzes packet structures and issues real-time alert logs.
    Returns: Dict containing alert details if triggered, else None.
    """
    src_ip = packet.get('src_ip')
    dst_ip = packet.get('dst_ip')
    protocol = packet.get('protocol')
    size = packet.get('size', 0)
    
    if not src_ip or not dst_ip:
        return None

    now = time.time()
    alert_info = None

    # Load current thresholds from SQLite settings
    try:
        settings = get_settings()
        thr_syn = int(settings.get('threshold_syn_flood', 20))
        thr_port = int(settings.get('threshold_port_scan', 15))
        thr_icmp = int(settings.get('threshold_icmp_flood', 10))
    except Exception:
        thr_syn, thr_port, thr_icmp = 20, 15, 10

    # Rule 1: Suspicious IP Blacklist Detection
    if src_ip in IP_BLACKLIST or dst_ip in IP_BLACKLIST:
        malicious_ip = src_ip if src_ip in IP_BLACKLIST else dst_ip
        description = f"Communication detected involving blacklisted IP: {malicious_ip}."
        alert_info = {
            'source_ip': src_ip,
            'destination_ip': dst_ip,
            'protocol': protocol,
            'attack_type': "Suspicious IP Communication",
            'severity': "HIGH",
            'description': description,
            'packet_size': size
        }

    # Rule 2: TCP SYN Flood Detection
    elif protocol == 'TCP' and packet.get('tcp_flags') == 'S':
        # Push SYN arrival time
        syn_tracker[src_ip].append(now)
        
        # Prune SYN records older than 1.0 second
        while syn_tracker[src_ip] and now - syn_tracker[src_ip][0] > 1.0:
            syn_tracker[src_ip].popleft()
            
        # Check rate against threshold
        if len(syn_tracker[src_ip]) > thr_syn:
            description = f"High volume of TCP SYN requests ({len(syn_tracker[src_ip])} pkts/s) detected from {src_ip}."
            alert_info = {
                'source_ip': src_ip,
                'destination_ip': dst_ip,
                'protocol': 'TCP',
                'attack_type': "SYN Flood Attack",
                'severity': "CRITICAL",
                'description': description,
                'packet_size': size
            }
            # Throttle alerts slightly by clearing history after trigger
            syn_tracker[src_ip].clear()

    # Rule 3: Port Scan Detection
    elif protocol in ('TCP', 'UDP') and packet.get('dst_port'):
        port = packet.get('dst_port')
        
        # Log unique ports hit by this IP within a 2.0-second sliding window
        port_tracker[src_ip][port] = now
        
        # Prune ports that haven't been scanned in the last 2.0 seconds
        expired_ports = [p for p, ts in port_tracker[src_ip].items() if now - ts > 2.0]
        for p in expired_ports:
            del port_tracker[src_ip][p]
            
        # Check unique ports count
        if len(port_tracker[src_ip]) > thr_port:
            description = f"Host scanned {len(port_tracker[src_ip])} unique ports in under 2 seconds. Potential Port Scan."
            alert_info = {
                'source_ip': src_ip,
                'destination_ip': dst_ip,
                'protocol': protocol,
                'attack_type': "Port Scan Discovery",
                'severity': "HIGH",
                'description': description,
                'packet_size': size
            }
            port_tracker[src_ip].clear()

    # Rule 4: ICMP Flood Detection
    elif protocol == 'ICMP' and packet.get('icmp_type') == 'echo-request':
        icmp_tracker[src_ip].append(now)
        
        # Prune ICMP timestamps older than 1.0 second
        while icmp_tracker[src_ip] and now - icmp_tracker[src_ip][0] > 1.0:
            icmp_tracker[src_ip].popleft()
            
        if len(icmp_tracker[src_ip]) > thr_icmp:
            description = f"Ping Flood (ICMP Echo Request rate: {len(icmp_tracker[src_ip])} pkts/s) detected from {src_ip}."
            alert_info = {
                'source_ip': src_ip,
                'destination_ip': dst_ip,
                'protocol': 'ICMP',
                'attack_type': "ICMP Flood Attack",
                'severity': "HIGH",
                'description': description,
                'packet_size': size
            }
            icmp_tracker[src_ip].clear()

    # Rule 5: Brute Force Login Detection (Simulated in packet payload)
    elif "fail" in str(packet.get('payload', '')).lower() and ("login" in str(packet.get('payload', '')).lower() or "auth" in str(packet.get('payload', '')).lower()):
        brute_force_tracker[src_ip].append(now)
        
        # Prune brute force records older than 10 seconds
        while brute_force_tracker[src_ip] and now - brute_force_tracker[src_ip][0] > 10.0:
            brute_force_tracker[src_ip].popleft()
            
        if len(brute_force_tracker[src_ip]) >= 5:
            description = f"5+ failed Authentication attempts detected from {src_ip} in 10 seconds."
            alert_info = {
                'source_ip': src_ip,
                'destination_ip': dst_ip,
                'protocol': protocol,
                'attack_type': "Brute Force Authentication",
                'severity': "CRITICAL",
                'description': description,
                'packet_size': size
            }
            brute_force_tracker[src_ip].clear()

    # If an alert is triggered, write it to SQLite and return it
    if alert_info:
        try:
            alert_id = log_alert(
                source_ip=alert_info['source_ip'],
                destination_ip=alert_info['destination_ip'],
                protocol=alert_info['protocol'],
                attack_type=alert_info['attack_type'],
                severity=alert_info['severity'],
                description=alert_info['description'],
                packet_size=alert_info['packet_size']
            )
            alert_info['id'] = alert_id
            alert_info['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        except Exception as e:
            print(f"[IDS Error] Failed to write alert log to DB: {e}")
            
        return alert_info
        
    return None

def process_parsed_packet(parsed_packet):
    """Updates real-time statistics, parses packet through IDS rules, and alerts the UI."""
    global traffic_accumulator
    
    # 1. Update traffic metrics accumulator (with lock safety)
    with stats_lock:
        traffic_accumulator['packet_count'] += 1
        traffic_accumulator['bytes_transferred'] += parsed_packet.get('size', 0)
        proto = parsed_packet.get('protocol')
        if proto == 'TCP':
            traffic_accumulator['tcp_count'] += 1
        elif proto == 'UDP':
            traffic_accumulator['udp_count'] += 1
        elif proto == 'ICMP':
            traffic_accumulator['icmp_count'] += 1

    # 2. Run packet through detection rules engine
    triggered_alert = check_ids_rules(parsed_packet)
    
    # 3. Stream back to Flask/Socket.IO callback
    if on_packet_received:
        try:
            on_packet_received(parsed_packet, triggered_alert)
        except Exception as e:
            # Catch exceptions in socket emission gracefully
            pass

def traffic_simulator_thread_run():
    """Generates realistic normal backgrounds and triggers custom attacks dynamically."""
    global stop_simulator
    print("[Simulator] Network Traffic Simulator Thread started.")
    
    # Mock parameters
    local_networks = ["192.168.1.15", "192.168.1.42", "192.168.1.77", "10.0.0.100", "10.0.0.150"]
    gateway = "192.168.1.254"
    web_servers = ["172.217.16.142", "142.250.190.46", "31.13.71.36", "13.107.4.52"]
    dns_servers = ["8.8.8.8", "1.1.1.1"]
    protocols = ['TCP', 'UDP', 'ICMP']
    
    while not stop_simulator:
        # Check if an attack has been requested
        if active_simulator_attacks:
            attack_type = active_simulator_attacks.popleft()
            print(f"[Simulator] Running attack simulation burst: {attack_type}")
            
            attacker_ip = f"192.168.99.{random.randint(10, 99)}"
            victim_ip = "192.168.1.100"
            
            if attack_type == 'syn_flood':
                # Generate a rapid burst of TCP SYN packets
                for _ in range(40):
                    pkt = {
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'src_ip': attacker_ip,
                        'dst_ip': victim_ip,
                        'protocol': 'TCP',
                        'src_port': random.randint(1024, 65535),
                        'dst_port': 80,
                        'size': 64,
                        'tcp_flags': 'S',  # SYN Flag
                        'info': f"TCP Request: Port 80 [SYN]",
                        'payload': ""
                    }
                    process_parsed_packet(pkt)
                    time.sleep(0.01)  # High speed
                    
            elif attack_type == 'port_scan':
                # Scan sequential/random ports
                target_ports = list(range(20, 100)) + [110, 443, 8080, 3306]
                random.shuffle(target_ports)
                for port in target_ports[:30]:
                    pkt = {
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'src_ip': attacker_ip,
                        'dst_ip': victim_ip,
                        'protocol': 'TCP',
                        'src_port': random.randint(1024, 65535),
                        'dst_port': port,
                        'size': 60,
                        'tcp_flags': 'S',
                        'info': f"TCP Probe: Port {port} [SYN]",
                        'payload': ""
                    }
                    process_parsed_packet(pkt)
                    time.sleep(0.05)
                    
            elif attack_type == 'icmp_flood':
                # Rapid ICMP echo requests
                for _ in range(25):
                    pkt = {
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'src_ip': attacker_ip,
                        'dst_ip': victim_ip,
                        'protocol': 'ICMP',
                        'src_port': None,
                        'dst_port': None,
                        'icmp_type': 'echo-request',
                        'size': 98,
                        'info': "ICMP Echo Request (ping)",
                        'payload': "abcdefghijklmnopqrstuvwabcdefghi"
                    }
                    process_parsed_packet(pkt)
                    time.sleep(0.02)
                    
            elif attack_type == 'suspicious_ip':
                # Generate connection to a known command-and-control server
                blacklisted = "45.227.254.10" # Command & Control blacklisted IP
                pkt = {
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'src_ip': "192.168.1.100",
                    'dst_ip': blacklisted,
                    'protocol': 'TCP',
                    'src_port': random.randint(3000, 9000),
                    'dst_port': 4444, # Metasploit reverse shell default port
                    'size': 256,
                    'tcp_flags': 'PA', # Push Ack
                    'info': "TCP Tunneling out to C2 server on Port 4444",
                    'payload': "reverse_shell_active"
                }
                process_parsed_packet(pkt)
                
            elif attack_type == 'brute_force':
                # Inject 6 failed authentication packets
                for i in range(6):
                    pkt = {
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'src_ip': attacker_ip,
                        'dst_ip': victim_ip,
                        'protocol': 'TCP',
                        'src_port': random.randint(4000, 5000),
                        'dst_port': 22, # SSH
                        'size': 120,
                        'tcp_flags': 'PA',
                        'info': f"SSH Login attempt #{i+1} failed",
                        'payload': "SSH-2.0-OpenSSH_8.2 Auth_Failed: invalid user root"
                    }
                    process_parsed_packet(pkt)
                    time.sleep(1.0)
            
            # Brief cooldown after an attack burst
            time.sleep(1.0)
            continue
            
        # Normal Traffic Generation (runs continually to simulate live environment)
        src = random.choice(local_networks)
        dst = random.choice(web_servers + dns_servers + [gateway])
        
        # 10% chance of inbound traffic
        if random.random() < 0.15:
            src, dst = dst, src
            
        proto = random.choice(protocols)
        size = random.randint(40, 1500)
        
        pkt = {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'src_ip': src,
            'dst_ip': dst,
            'protocol': proto,
            'size': size
        }
        
        if proto == 'TCP':
            pkt['src_port'] = random.randint(1024, 65535)
            pkt['dst_port'] = random.choice([80, 443, 8080, 22])
            pkt['tcp_flags'] = random.choice(['S', 'A', 'PA', 'FA'])
            flag_desc = "SYN" if pkt['tcp_flags']=='S' else "ACK" if pkt['tcp_flags']=='A' else "PUSH-ACK" if pkt['tcp_flags']=='PA' else "FIN"
            pkt['info'] = f"TCP {pkt['src_port']} -> {pkt['dst_port']} [{flag_desc}] Size: {size}B"
            pkt['payload'] = "GET / HTTP/1.1\r\nHost: local\r\n\r\n" if pkt['dst_port'] == 80 else ""
            
        elif proto == 'UDP':
            pkt['src_port'] = random.randint(1024, 65535)
            pkt['dst_port'] = random.choice([53, 123, 161])
            if pkt['dst_port'] == 53:
                pkt['info'] = f"DNS Query: resolve secure-bank.com"
                pkt['payload'] = "secure-bank.com A"
            else:
                pkt['info'] = f"UDP Session: Port {pkt['src_port']} -> {pkt['dst_port']}"
                pkt['payload'] = ""
                
        elif proto == 'ICMP':
            pkt['src_port'] = None
            pkt['dst_port'] = None
            pkt['icmp_type'] = random.choice(['echo-request', 'echo-reply'])
            pkt['info'] = f"ICMP Ping: {pkt['icmp_type'].replace('-', ' ')}"
            pkt['payload'] = "abcdefghijklmnopqrstuvwabcdefghi"
            
        process_parsed_packet(pkt)
        
        # Sleep for a random interval to simulate realistic traffic rates
        time.sleep(random.uniform(0.3, 1.2))

tshark_process = None

def live_sniffer_thread_run():
    """Live network packet capture using TShark command-line utility."""
    global stop_sniffer, active_interface, tshark_process
    print(f"[Sniffer] TShark live packet capture thread started on interface: {active_interface}")
    
    # 1. Locate TShark on Windows
    tshark_path = "tshark"
    # Try standard Windows installation path
    default_win_path = r"C:\Program Files\Wireshark\tshark.exe"
    if os.path.exists(default_win_path):
        tshark_path = default_win_path
        
    # Determine sniffing interface
    iface_param = None if active_interface == "Default" else active_interface
    
    # Build TShark command
    # -l: flush stdout immediately (enables real-time line-by-line streaming)
    # -T fields: outputs specific field columns separated by a comma (highly lightweight and fast)
    cmd = [
        tshark_path,
        "-l",
        "-T", "fields",
        "-E", "separator=,",
        "-e", "frame.time",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "ip.proto",
        "-e", "frame.len",
        "-e", "tcp.flags",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "icmp.type"
    ]
    
    if iface_param:
        cmd.extend(["-i", iface_param])
        
    print(f"[Sniffer] Running TShark command: {' '.join(cmd)}")
    
    try:
        tshark_process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1  # line buffered
        )
        
        # Read stdout line-by-line in real-time
        for line in tshark_process.stdout:
            if stop_sniffer:
                break
                
            line = line.strip()
            if not line:
                continue
                
            # Parse CSV columns
            cols = line.split(',')
            if len(cols) < 5:
                continue
                
            frame_time = cols[0]
            src_ip = cols[1]
            dst_ip = cols[2]
            proto_num = cols[3]
            size_str = cols[4]
            
            if not src_ip or not dst_ip:
                continue
                
            try:
                size = int(size_str)
            except ValueError:
                size = 0
                
            # Protocols numbers: 6=TCP, 17=UDP, 1=ICMP
            proto = "OTHER"
            pkt_info = "IP Packet"
            tcp_flags = None
            src_port = None
            dst_port = None
            icmp_type = None
            
            # Map protocol
            if proto_num == '6':
                proto = "TCP"
                # tcp.flags, tcp.srcport, tcp.dstport are indices 5, 6, 7
                flags_val = cols[5] if len(cols) > 5 else ""
                sport_val = cols[6] if len(cols) > 6 else ""
                dport_val = cols[7] if len(cols) > 7 else ""
                
                try:
                    src_port = int(sport_val) if sport_val else None
                    dst_port = int(dport_val) if dport_val else None
                except ValueError:
                    pass
                    
                # Parse TCP flags (e.g. 0x0002 or 0x02 is SYN)
                if '0x0002' in flags_val or '0x02' in flags_val or 'S' in flags_val:
                    tcp_flags = 'S'
                elif '0x0018' in flags_val or '0x18' in flags_val or 'P' in flags_val or 'PA' in flags_val:
                    tcp_flags = 'PA'
                else:
                    tcp_flags = 'A'
                    
                pkt_info = f"TCP {src_port} -> {dst_port} [Flags: {flags_val}]"
                
            elif proto_num == '17':
                proto = "UDP"
                # udp.srcport, udp.dstport are indices 8, 9
                sport_val = cols[8] if len(cols) > 8 else ""
                dport_val = cols[9] if len(cols) > 9 else ""
                
                try:
                    src_port = int(sport_val) if sport_val else None
                    dst_port = int(dport_val) if dport_val else None
                except ValueError:
                    pass
                    
                pkt_info = f"UDP {src_port} -> {dst_port}"
                
            elif proto_num == '1':
                proto = "ICMP"
                # icmp.type is index 10
                type_val = cols[10] if len(cols) > 10 else ""
                
                if type_val == '8':
                    icmp_type = "echo-request"
                elif type_val == '0':
                    icmp_type = "echo-reply"
                    
                pkt_info = f"ICMP Packet (Type: {type_val})"
                
            parsed_packet = {
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': proto,
                'src_port': src_port,
                'dst_port': dst_port,
                'tcp_flags': tcp_flags,
                'icmp_type': icmp_type,
                'size': size,
                'info': pkt_info,
                'payload': ""  # payload is skipped in command line fields to optimize speed
            }
            
            process_parsed_packet(parsed_packet)
            
    except Exception as e:
        print(f"[Sniffer Error] TShark sniffer thread encountered an error: {e}")
        print("[Sniffer Fallback] TShark is not installed in standard path or admin permissions are missing.")
        print("[Sniffer Fallback] Automatically falling back to high-fidelity Traffic Simulator Mode...")
        
        try:
            from database import update_setting
            update_setting('simulator_mode', 'true')
        except Exception:
            pass
            
        global simulator_thread, stop_simulator
        stop_simulator = False
        simulator_thread = threading.Thread(target=traffic_simulator_thread_run, daemon=True)
        simulator_thread.start()

def traffic_db_writer_thread_run():
    """Flushes aggregated traffic counts to SQLite every minute."""
    global stop_sniffer, stop_simulator, traffic_accumulator
    print("[Traffic Logger] Background DB Stats Logger started.")
    
    while not (stop_sniffer and stop_simulator):
        time.sleep(60.0) # Aggregate per minute
        
        with stats_lock:
            p_cnt = traffic_accumulator['packet_count']
            b_trf = traffic_accumulator['bytes_transferred']
            t_cnt = traffic_accumulator['tcp_count']
            u_cnt = traffic_accumulator['udp_count']
            i_cnt = traffic_accumulator['icmp_count']
            
            # Reset values for the next bucket
            traffic_accumulator = {
                'packet_count': 0,
                'bytes_transferred': 0,
                'tcp_count': 0,
                'udp_count': 0,
                'icmp_count': 0
            }
            
        if p_cnt > 0:
            try:
                log_traffic_stats(p_cnt, b_trf, t_cnt, u_cnt, i_cnt)
            except Exception as e:
                print(f"[Traffic Logger Error] Failed flushing stats to DB: {e}")

def start_ids_engine(callback_func):
    """Initializes and runs sniffer, simulator, and logging threads."""
    global sniffer_thread, simulator_thread, db_logger_thread
    global stop_sniffer, stop_simulator, on_packet_received, active_interface
    
    on_packet_received = callback_func
    stop_sniffer = False
    stop_simulator = False
    
    # Load settings from Database
    try:
        settings = get_settings()
        simulator_active = settings.get('simulator_mode', 'true').lower() == 'true'
        active_interface = settings.get('sniff_interface', 'Default')
    except Exception:
        simulator_active = True
        active_interface = "Default"
        
    reset_detection_trackers()

    # Start the DB logger thread
    db_logger_thread = threading.Thread(target=traffic_db_writer_thread_run, daemon=True)
    db_logger_thread.start()

    # Start packet collection modules
    if simulator_active:
        simulator_thread = threading.Thread(target=traffic_simulator_thread_run, daemon=True)
        simulator_thread.start()
        print("[Engine] Traffic Simulator successfully started.")
    else:
        sniffer_thread = threading.Thread(target=live_sniffer_thread_run, daemon=True)
        sniffer_thread.start()
        print(f"[Engine] Live Packet Sniffer successfully started on interface '{active_interface}'.")

def restart_ids_engine(callback_func):
    """Hot-restarts the sniffer engine to apply setting alterations (e.g. interface changes)."""
    stop_ids_engine()
    # Briefly sleep to allow existing threads to terminate
    time.sleep(0.5)
    start_ids_engine(callback_func)
    print("[Engine] Core engine rebooted successfully.")

def stop_ids_engine():
    """Gracefully triggers termination signals on background loops."""
    global stop_sniffer, stop_simulator, tshark_process
    stop_sniffer = True
    stop_simulator = True
    
    # Force close TShark process if it is running
    if tshark_process:
        try:
            tshark_process.terminate()
            tshark_process.wait(timeout=1.0)
        except Exception:
            try:
                tshark_process.kill()
            except Exception:
                pass
        tshark_process = None
        
    print("[Engine] Termination signals dispatched to threads.")
