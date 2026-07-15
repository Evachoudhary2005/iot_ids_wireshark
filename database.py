import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sentinel_ids.db')

def get_db_connection():
    """Create a thread-safe connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database tables and default configuration settings."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Create alerts table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL,
            protocol TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT,
            packet_size INTEGER DEFAULT 0
        )
    ''')

    # Create traffic stats table (aggregated hourly/minute-level buckets)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS traffic_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            packet_count INTEGER DEFAULT 0,
            bytes_transferred INTEGER DEFAULT 0,
            tcp_count INTEGER DEFAULT 0,
            udp_count INTEGER DEFAULT 0,
            icmp_count INTEGER DEFAULT 0
        )
    ''')

    # Create settings table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    ''')

    # Insert default settings if they do not exist
    default_settings = {
        'simulator_mode': 'true',
        'sniff_interface': 'Default',
        'threshold_syn_flood': '20',       # packets per second
        'threshold_port_scan': '15',      # unique ports per 2 seconds
        'threshold_icmp_flood': '10',     # ping requests per second
        'email_alerts_enabled': 'false',
        'email_recipient': 'admin@sentinelnet.local',
        'smtp_host': 'smtp.gmail.com',
        'smtp_port': '587',
        'smtp_user': '',
        'smtp_pass': ''
    }

    for key, val in default_settings.items():
        cursor.execute('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)', (key, val))

    conn.commit()
    conn.close()
    print("[DB] SQLite database initialized successfully.")

def log_alert(source_ip, destination_ip, protocol, attack_type, severity, description, packet_size=0):
    """Log a detected security alert to the database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Store timestamp in ISO 8601 format for easy parsing on frontend
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    cursor.execute('''
        INSERT INTO alerts (timestamp, source_ip, destination_ip, protocol, attack_type, severity, description, packet_size)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (now_str, source_ip, destination_ip, protocol.upper(), attack_type, severity.upper(), description, packet_size))
    
    alert_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return alert_id

def get_alerts(limit=100, attack_type=None, severity=None, search=None):
    """Retrieve filtered alerts from the database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    query = "SELECT * FROM alerts WHERE 1=1"
    params = []
    
    if attack_type:
        query += " AND attack_type = ?"
        params.append(attack_type)
        
    if severity:
        query += " AND severity = ?"
        params.append(severity.upper())
        
    if search:
        query += " AND (source_ip LIKE ? OR destination_ip LIKE ? OR description LIKE ?)"
        search_param = f"%{search}%"
        params.extend([search_param, search_param, search_param])
        
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    
    return [dict(row) for row in rows]

def clear_alerts():
    """Delete all logs from the alerts history."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()

def log_traffic_stats(packet_count, bytes_transferred, tcp_count, udp_count, icmp_count):
    """Log incremental network traffic metrics. Aggregates data into the latest minute bucket."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:00')  # Round to the minute
    
    # Check if a bucket for this minute already exists
    cursor.execute("SELECT id, packet_count, bytes_transferred, tcp_count, udp_count, icmp_count FROM traffic_stats WHERE timestamp = ?", (now_str,))
    row = cursor.fetchone()
    
    if row:
        # Update existing minute bucket
        cursor.execute('''
            UPDATE traffic_stats 
            SET packet_count = packet_count + ?,
                bytes_transferred = bytes_transferred + ?,
                tcp_count = tcp_count + ?,
                udp_count = udp_count + ?,
                icmp_count = icmp_count + ?
            WHERE id = ?
        ''', (packet_count, bytes_transferred, tcp_count, udp_count, icmp_count, row['id']))
    else:
        # Insert a new minute bucket
        cursor.execute('''
            INSERT INTO traffic_stats (timestamp, packet_count, bytes_transferred, tcp_count, udp_count, icmp_count)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (now_str, packet_count, bytes_transferred, tcp_count, udp_count, icmp_count))
        
    conn.commit()
    conn.close()

def get_traffic_analytics():
    """Retrieve summarized analytics for dynamic dashboard visualization."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. Alert distribution by Attack Type
    cursor.execute("SELECT attack_type, COUNT(*) as count FROM alerts GROUP BY attack_type")
    attack_types = {row['attack_type']: row['count'] for row in cursor.fetchall()}
    
    # 2. Alert distribution by Severity
    cursor.execute("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity")
    severities = {row['severity']: row['count'] for row in cursor.fetchall()}
    
    # 3. Aggregated protocol volumes
    cursor.execute("SELECT SUM(tcp_count) as tcp, SUM(udp_count) as udp, SUM(icmp_count) as icmp FROM traffic_stats")
    row = cursor.fetchone()
    protocols = {
        'TCP': row['tcp'] or 0,
        'UDP': row['udp'] or 0,
        'ICMP': row['icmp'] or 0
    }
    
    # 4. Total stats counts
    cursor.execute("SELECT COUNT(*) as total_alerts FROM alerts")
    total_alerts = cursor.fetchone()['total_alerts']
    
    cursor.execute("SELECT SUM(packet_count) as total_packets, SUM(bytes_transferred) as total_bytes FROM traffic_stats")
    stats_row = cursor.fetchone()
    total_packets = stats_row['total_packets'] or 0
    total_bytes = stats_row['total_bytes'] or 0
    
    # 5. Top 5 attacking Source IPs
    cursor.execute("SELECT source_ip, COUNT(*) as count FROM alerts GROUP BY source_ip ORDER BY count DESC LIMIT 5")
    top_ips = [dict(row) for row in cursor.fetchall()]

    # 6. Timeline of last 10 minutes of traffic
    cursor.execute("SELECT timestamp, packet_count, bytes_transferred FROM traffic_stats ORDER BY id DESC LIMIT 10")
    timeline = [dict(row) for row in cursor.fetchall()]
    timeline.reverse()  # Chronological order

    conn.close()
    
    return {
        'attack_types': attack_types,
        'severities': severities,
        'protocols': protocols,
        'total_alerts': total_alerts,
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        'top_ips': top_ips,
        'timeline': timeline
    }

def get_settings():
    """Retrieve all setting key-value pairs as a standard Python dictionary."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT key, value FROM settings")
    rows = cursor.fetchall()
    conn.close()
    return {row['key']: row['value'] for row in rows}

def get_setting(key, default=None):
    """Retrieve a single setting value."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT value FROM settings WHERE key = ?", (key,))
    row = cursor.fetchone()
    conn.close()
    return row['value'] if row else default

def update_setting(key, value):
    """Update or insert a system configuration setting."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO settings (key, value) 
        VALUES (?, ?) 
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
    ''', (key, str(value)))
    conn.commit()
    conn.close()
