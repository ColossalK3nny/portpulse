"""Small, explainable heuristics for classifying observed traffic.

This is intentionally not an intrusion-prevention engine.  Every score is
accompanied by human-readable reasons so the dashboard never presents a
black-box verdict as fact.
"""

SENSITIVE_PORTS = {
    21, 22, 23, 25, 110, 135, 139, 143, 445, 1433, 3306, 3389, 5432,
    5900, 6379, 8080, 8443, 9200, 11211, 27017,
}

SERVICE_BY_PORT = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3",
    143: "IMAP", 445: "SMB", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}

HIGH_RISK_PATHS = (
    "/.env",
    "/.git/",
    "/wp-config",
    "/vendor/phpunit",
    "/cgi-bin/",
)

AUTOMATION_PATHS = (
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/actuator",
    "/server-status",
)

DATABASE_COMMANDS = {
    6379: ("ping", "info", "config get", "slaveof", "replicaof", "flushall"),
    27017: ("ismaster", "listdatabases", "getlog", '"hello"'),
}

CRAWLER_MARKERS = (
    "curl/", "wget/", "python-requests", "go-http-client", "masscan",
    "zgrab", "nmap scripting engine",
)

CATEGORY_PRIORITY = {
    "unclassified": 0,
    "blocked_probe": 1,
    "automated_client": 2,
    "crawler": 3,
    "service_scanner": 4,
    "web_scanner": 5,
    "port_scanner": 6,
    "brute_force": 7,
    "database_scanner": 8,
    "exploit_scanner": 9,
}


def service_for_port(port):
    return SERVICE_BY_PORT.get(port)


def classify_event(
    *, source_kind, destination_port, event_type, target=None, flags=None,
    raw_data=None,
):
    """Return a bounded risk score, a category and the reasons behind them."""
    score = 0
    category = "unclassified"
    reasons = []

    if source_kind == "ufw":
        score += 10
        category = "blocked_probe"
        reasons.append("a tűzfal blokkolta")

    normalized_flags = set(flags or [])
    if "SYN" in normalized_flags:
        score += 10
        reasons.append("új TCP kapcsolatot próbált nyitni")

    if destination_port in SENSITIVE_PORTS:
        score += 20
        category = "service_scanner"
        reasons.append("gyakran keresett szolgáltatásport")

    normalized_target = (target or "").lower()
    normalized_payload = (raw_data or "").lower()
    if any(path in normalized_target for path in HIGH_RISK_PATHS):
        score += 55
        category = "exploit_scanner"
        reasons.append("érzékeny fájlt vagy ismert exploit útvonalat keresett")
    elif any(path in normalized_target for path in AUTOMATION_PATHS):
        score += 35
        category = "web_scanner"
        reasons.append("tipikus automatizált webes célpont")

    command_markers = DATABASE_COMMANDS.get(destination_port, ())
    if any(marker in normalized_payload for marker in command_markers):
        score += 45
        if CATEGORY_PRIORITY[category] < CATEGORY_PRIORITY["database_scanner"]:
            category = "database_scanner"
        reasons.append("automatizált adatbázis-parancsot küldött")

    if any(marker in normalized_payload for marker in CRAWLER_MARKERS):
        score += 15
        if CATEGORY_PRIORITY[category] < CATEGORY_PRIORITY["crawler"]:
            category = "crawler"
        reasons.append("automatizált kliensazonosító")

    if event_type == "protocol_banner":
        score += 10
        if category == "unclassified":
            category = "automated_client"
        reasons.append("protokoll-bannert küldött")

    return min(score, 100), category, reasons


def classify_behavior(*, event_count, distinct_ports, ssh_attempts, duration_seconds):
    """Score repeated behaviour seen from one source in a five-minute window."""
    score = 0
    category = "unclassified"
    reasons = []
    duration = max(1, int(duration_seconds or 0))

    if distinct_ports >= 20:
        score += 50
        category = "port_scanner"
        reasons.append(f"{distinct_ports} port, {duration} másodperc alatt")
    elif distinct_ports >= 8:
        score += 35
        category = "port_scanner"
        reasons.append(f"{distinct_ports} port, {duration} másodperc alatt")
    elif distinct_ports >= 4:
        score += 20
        category = "port_scanner"
        reasons.append(f"{distinct_ports} különböző port rövid időn belül")

    if ssh_attempts >= 20:
        score += 55
        category = "brute_force"
        reasons.append(f"{ssh_attempts} SSH-próbálkozás 5 percen belül")
    elif ssh_attempts >= 8:
        score += 35
        category = "brute_force"
        reasons.append(f"{ssh_attempts} SSH-próbálkozás 5 percen belül")

    if event_count >= 100:
        score += 20
        reasons.append(f"{event_count} esemény 5 percen belül")
    elif event_count >= 30:
        score += 10
        reasons.append(f"{event_count} esemény 5 percen belül")

    return min(score, 100), category, reasons


def merge_classification(base_score, base_category, base_reasons, behavior):
    """Combine event and behaviour scores without losing the stronger label."""
    behavior_score, behavior_category, behavior_reasons = behavior
    category = base_category
    if CATEGORY_PRIORITY.get(behavior_category, 0) > CATEGORY_PRIORITY.get(base_category, 0):
        category = behavior_category

    reasons = list(dict.fromkeys([*(base_reasons or []), *behavior_reasons]))
    return min(int(base_score or 0) + behavior_score, 100), category, reasons
