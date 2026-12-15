
"""
SOC Detection and Alert Monitoring Engine
Version: 1.0

Features:
- Security event monitoring
- Brute-force attack detection
- Severity-based alert classification
- Alert deduplication
- JSON state persistence
- MITRE ATT&CK mapping
- High-priority alert escalation

Note: Uses simulated security events.
"""

import time
import json
import logging
from pathlib import Path
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from collections import defaultdict


# ==========================================
# CONFIGURATION
# ==========================================

POLL_INTERVAL = 10
STATE_FILE = Path("processed_alerts.json")

SEVERITY_ORDER = {
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4
}

ESCALATION_THRESHOLD = 3

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)


# ==========================================
# SECURITY EVENT MODEL
# ==========================================

@dataclass
class SecurityEvent:
    event_id: str
    event_type: str
    source_ip: str
    user: str
    host: str
    timestamp: datetime


# ==========================================
# ALERT MODEL
# ==========================================

@dataclass
class Alert:
    alert_id: str
    rule_id: str
    alert_type: str
    severity: str
    source_ip: str
    user: str
    mitre_tactic: str
    recommended_action: str

    @property
    def is_escalation(self):
        return (
            SEVERITY_ORDER.get(self.severity, 0)
            >= ESCALATION_THRESHOLD
        )


# ==========================================
# PERSISTENT ALERT STORAGE
# ==========================================

def load_processed():

    if STATE_FILE.exists():
        try:
            return set(json.loads(STATE_FILE.read_text()))
        except (json.JSONDecodeError, OSError):
            logging.warning("Unable to read state file. Starting fresh.")

    return set()


def save_processed(seen):

    STATE_FILE.write_text(
        json.dumps(sorted(seen), indent=4)
    )


# ==========================================
# DETECTION PLAYBOOK
# ==========================================

class BruteForcePlaybook:

    METADATA = {
        "playbook_id": "PB-001",
        "name": "Brute Force Attack",
        "severity": "High",
        "mitre_tactic": "TA0006 - Credential Access",
        "recommended_action": (
            "Investigate source IP, review account activity "
            "and check successful logins."
        )
    }

    THRESHOLD = 5
    WINDOW = timedelta(seconds=60)

    def __init__(self):
        self.failed_attempts = defaultdict(list)

    def match(self, event):

        if event.event_type != "failed_login":
            return False

        key = event.source_ip
        now = event.timestamp

        self.failed_attempts[key] = [
            timestamp
            for timestamp in self.failed_attempts[key]
            if timedelta(0) <= now - timestamp < self.WINDOW
        ]

        self.failed_attempts[key].append(now)

        return len(self.failed_attempts[key]) >= self.THRESHOLD


# ==========================================
# SIMULATED SECURITY EVENT SOURCE
# ==========================================

def generate_fake_events():

    now = datetime.now()

    events = [

        SecurityEvent(
            "EVT-001", "failed_login",
            "192.168.1.50", "admin",
            "SERVER-01", now
        ),

        SecurityEvent(
            "EVT-002", "failed_login",
            "192.168.1.50", "admin",
            "SERVER-01", now
        ),

        SecurityEvent(
            "EVT-003", "failed_login",
            "192.168.1.50", "admin",
            "SERVER-01", now
        ),

        SecurityEvent(
            "EVT-004", "failed_login",
            "192.168.1.50", "admin",
            "SERVER-01", now
        ),

        SecurityEvent(
            "EVT-005", "failed_login",
            "192.168.1.50", "admin",
            "SERVER-01", now
        ),

        SecurityEvent(
            "EVT-006", "suspicious_powershell",
            "192.168.1.25", "john",
            "SERVER-02", now
        ),

        SecurityEvent(
            "EVT-007", "malware_detected",
            "192.168.1.75", "alice",
            "SERVER-03", now
        )
    ]

    return events


# ==========================================
# ALERT CLASSIFICATION
# ==========================================

def classify_event(event):

    classifications = {

        "failed_login": "Medium",

        "suspicious_powershell": "High",

        "malware_detected": "Critical",

        "port_scan": "Low"
    }

    return classifications.get(event.event_type, "Low")


# ==========================================
# ALERT CREATION
# ==========================================

def create_alert(event, rule=None):

    if rule:

        metadata = rule.METADATA

        return Alert(
            alert_id=f"{metadata['playbook_id']}-{event.source_ip}",
            rule_id=metadata["playbook_id"],
            alert_type=metadata["name"],
            severity=metadata["severity"],
            source_ip=event.source_ip,
            user=event.user,
            mitre_tactic=metadata["mitre_tactic"],
            recommended_action=metadata["recommended_action"]
        )

    severity = classify_event(event)

    return Alert(
        alert_id=f"{event.event_id}",
        rule_id="GENERAL-001",
        alert_type=event.event_type,
        severity=severity,
        source_ip=event.source_ip,
        user=event.user,
        mitre_tactic="Not mapped",
        recommended_action="Investigate the security event."
    )


# ==========================================
# ALERT LOGGING
# ==========================================

def log_alert(alert):

    logging.info(
        "%s | %s | IP: %s | User: %s",
        alert.severity,
        alert.alert_type,
        alert.source_ip,
        alert.user
    )


# ==========================================
# ALERT ESCALATION
# ==========================================

def escalate_alert(alert):

    if alert.is_escalation:

        print("\n" + "=" * 60)

        print("🚨 SECURITY ALERT ESCALATION")

        print(f"Alert ID  : {alert.alert_id}")
        print(f"Severity  : {alert.severity}")
        print(f"Attack    : {alert.alert_type}")
        print(f"Source IP : {alert.source_ip}")
        print(f"User      : {alert.user}")
        print(f"MITRE     : {alert.mitre_tactic}")

        print(f"Action    : {alert.recommended_action}")

        print("Status    : Immediate investigation required.")

        print("=" * 60 + "\n")


# ==========================================
# SOC DETECTION ENGINE
# ==========================================

class SOCDetectionEngine:

    def __init__(self):

        self.seen = load_processed()

        self.playbooks = [
            BruteForcePlaybook()
        ]

        logging.info("SOC Detection Engine initialized.")

        logging.info(
            "Loaded %d detection playbook(s).",
            len(self.playbooks)
        )

    def process_event(self, event):

        matched_playbooks = []

        # Run detection playbooks

        for playbook in self.playbooks:

            if playbook.match(event):
                matched_playbooks.append(playbook)

        # Generate playbook alerts

        if matched_playbooks:

            for playbook in matched_playbooks:

                alert = create_alert(event, playbook)

                self.handle_alert(alert)

        # Handle other security events

        elif event.event_type != "failed_login":

            alert = create_alert(event)

            self.handle_alert(alert)

    def handle_alert(self, alert):

        if alert.alert_id in self.seen:
            return

        self.seen.add(alert.alert_id)

        log_alert(alert)

        escalate_alert(alert)

        save_processed(self.seen)

    def run(self):

        print("\n" + "=" * 60)
        print("       SOC DETECTION ENGINE v1.0")
        print("=" * 60)

        print(f"Polling Interval: {POLL_INTERVAL} seconds")

        print("Monitoring security events...")
        print("Press CTRL+C to stop.\n")

        try:

            while True:

                events = generate_fake_events()

                for event in events:

                    self.process_event(event)

                time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:

            save_processed(self.seen)

            print("\n[!] SOC Engine stopped.")
            print("[!] Alert state saved.")


# ==========================================
# MAIN EXECUTION
# ==========================================

if __name__ == "__main__":

    engine = SOCDetectionEngine()

    engine.run()
