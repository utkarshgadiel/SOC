"""
Fake data generator for Gadiel SOC — v2.

Generates realistic, diverse SOC data for all 7 ORM tables.
Key improvements over v1:
  - 16 distinct Sigma rules; alert uses the actual matched rule's data.
  - Weighted severity distribution (critical 10%, high 20%, medium 35%, low 25%, info 10%).
  - Weighted status distribution (new 25%, acknowledged 25%, escalated 20%, resolved 20%, fp 10%).
  - Timestamps spread over 30 days; ~35% of alerts within last 24h for dashboard charts.
  - 20 source IPs, 12 hosts, 12 users, 10 domains — no single value dominates.
  - Incident titles, summaries, and investigation narratives vary per incident type.
"""

from __future__ import annotations

import random
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

import numpy as np

from schemas.alert import Alert, SigmaRuleMatch
from schemas.enums import (
    AlertStatus,
    DocumentType,
    EntityType,
    IncidentStatus,
    IncidentType,
    IocType,
    RiskLevel,
    Severity,
)
from schemas.event import Event
from schemas.incident import Incident, IocReputationResult, MitreTechnique, RiskScore


# ---------------------------------------------------------------------------
# Pools
# ---------------------------------------------------------------------------

_HOSTS = [
    "dc-primary.corp.local", "dc-secondary.corp.local",
    "web-prod-01.corp.local", "web-prod-02.corp.local",
    "api-gateway-01.corp.local", "db-master-01.corp.local",
    "db-replica-01.corp.local", "file-srv-01.corp.local",
    "jump-host-01.corp.local", "build-agent-01.corp.local",
    "workstation-jsmith.corp.local", "workstation-aprovost.corp.local",
]

_HOST_IPS = {
    "dc-primary.corp.local": "10.0.1.5",
    "dc-secondary.corp.local": "10.0.1.6",
    "web-prod-01.corp.local": "10.0.2.10",
    "web-prod-02.corp.local": "10.0.2.11",
    "api-gateway-01.corp.local": "10.0.2.20",
    "db-master-01.corp.local": "10.0.3.10",
    "db-replica-01.corp.local": "10.0.3.11",
    "file-srv-01.corp.local": "10.0.4.5",
    "jump-host-01.corp.local": "10.0.5.1",
    "build-agent-01.corp.local": "10.0.6.10",
    "workstation-jsmith.corp.local": "10.0.10.55",
    "workstation-aprovost.corp.local": "10.0.10.72",
}

_USERS = [
    "jsmith", "aprovost", "r.chen", "m.webb",
    "svc_backup", "svc_deploy", "svc_monitor",
    "admin", "helpdesk01", "contractor_temp01",
    "SYSTEM", "NETWORK SERVICE",
]

_SOURCE_IPS = [
    # Internal
    "10.0.1.5", "10.0.2.10", "10.0.10.55", "10.0.10.72",
    "10.0.5.1", "10.0.3.10",
    # External / threat actor
    "185.220.101.47", "91.108.4.55", "45.33.32.156",
    "198.51.100.23", "203.0.113.74", "212.102.63.88",
    "77.88.55.66", "194.165.16.72",
    # VPN / proxy
    "104.21.45.123", "172.67.181.99",
    # Cloud egress
    "34.117.96.200", "35.190.72.241",
    # Partner network
    "192.0.2.100", "198.18.0.250",
]

_DOMAINS = [
    "update-cdn.secure-patch.net", "api.telemetry-collector.ru",
    "cdn.d0wnload-now.top", "mx.phish-corp.email",
    "c2-beacon.malware-c2.com", "exfil.dns-tunnel.xyz",
    "corp.local", "github.com", "microsoft.com", "amazonaws.com",
]

_LOG_SOURCES = [
    "windows_security", "windows_sysmon", "syslog",
    "firewall_palo", "proxy_squid", "edr_crowdstrike",
    "network_ids_suricata", "aws_cloudtrail",
]

_IOC_VALUES = [
    ("malicious-loader.exe", IocType.HASH),
    ("c2-beacon.malware-c2.com", IocType.DOMAIN),
    ("185.220.101.47", IocType.IP),
    ("exfil.dns-tunnel.xyz", IocType.DOMAIN),
    ("91.108.4.55", IocType.IP),
    ("hxxp://cdn.d0wnload-now.top/stage2.bin", IocType.URL),
    ("d41d8cd98f00b204e9800998ecf8427e", IocType.HASH),
]


# ---------------------------------------------------------------------------
# Rule library — 16 distinct detection rules
# ---------------------------------------------------------------------------

def _build_rule_library() -> list[dict]:
    """Build rule library with stable generated UUIDs."""
    rules = [
        {
            "name": "brute_force_ssh",
            "title": "SSH Brute Force Login Attempt",
            "severity": "high",
            "tags": ["attack.credential_access", "attack.t1110.001"],
            "mitre_ids": ["T1110.001"],
            "tactic": "Credential Access",
        },
        {
            "name": "powershell_encoded_command",
            "title": "PowerShell Encoded Command Execution",
            "severity": "high",
            "tags": ["attack.execution", "attack.t1059.001"],
            "mitre_ids": ["T1059.001"],
            "tactic": "Execution",
        },
        {
            "name": "credential_dumping_lsass",
            "title": "LSASS Memory Dump Detected",
            "severity": "critical",
            "tags": ["attack.credential_access", "attack.t1003.001"],
            "mitre_ids": ["T1003.001"],
            "tactic": "Credential Access",
        },
        {
            "name": "lateral_movement_smb",
            "title": "Lateral Movement via SMB Share",
            "severity": "high",
            "tags": ["attack.lateral_movement", "attack.t1021.002"],
            "mitre_ids": ["T1021.002"],
            "tactic": "Lateral Movement",
        },
        {
            "name": "data_exfil_dns_tunneling",
            "title": "Data Exfiltration via DNS Tunneling",
            "severity": "critical",
            "tags": ["attack.exfiltration", "attack.t1048.003"],
            "mitre_ids": ["T1048.003"],
            "tactic": "Exfiltration",
        },
        {
            "name": "privilege_escalation_token",
            "title": "Access Token Manipulation Detected",
            "severity": "high",
            "tags": ["attack.privilege_escalation", "attack.t1134.001"],
            "mitre_ids": ["T1134.001"],
            "tactic": "Privilege Escalation",
        },
        {
            "name": "defense_evasion_base64",
            "title": "Base64 Obfuscated Payload in Command Line",
            "severity": "medium",
            "tags": ["attack.defense_evasion", "attack.t1027"],
            "mitre_ids": ["T1027"],
            "tactic": "Defense Evasion",
        },
        {
            "name": "persistence_registry_run_key",
            "title": "Suspicious Registry Run Key Modification",
            "severity": "medium",
            "tags": ["attack.persistence", "attack.t1547.001"],
            "mitre_ids": ["T1547.001"],
            "tactic": "Persistence",
        },
        {
            "name": "discovery_network_scan",
            "title": "Internal Network Scanning Activity",
            "severity": "medium",
            "tags": ["attack.discovery", "attack.t1046"],
            "mitre_ids": ["T1046"],
            "tactic": "Discovery",
        },
        {
            "name": "c2_beaconing_http",
            "title": "Periodic HTTP Beacon to Known Bad Domain",
            "severity": "critical",
            "tags": ["attack.command_and_control", "attack.t1071.001"],
            "mitre_ids": ["T1071.001"],
            "tactic": "Command and Control",
        },
        {
            "name": "ransomware_mass_encryption",
            "title": "Mass File Encryption Activity Detected",
            "severity": "critical",
            "tags": ["attack.impact", "attack.t1486"],
            "mitre_ids": ["T1486"],
            "tactic": "Impact",
        },
        {
            "name": "phishing_macro_execution",
            "title": "Office Document Macro Spawning Shell",
            "severity": "high",
            "tags": ["attack.initial_access", "attack.t1566.001"],
            "mitre_ids": ["T1566.001"],
            "tactic": "Initial Access",
        },
        {
            "name": "recon_ad_enumeration",
            "title": "Active Directory Account Enumeration",
            "severity": "low",
            "tags": ["attack.discovery", "attack.t1087.002"],
            "mitre_ids": ["T1087.002"],
            "tactic": "Discovery",
        },
        {
            "name": "suspicious_scheduled_task",
            "title": "Suspicious Scheduled Task Created by Non-Admin",
            "severity": "medium",
            "tags": ["attack.persistence", "attack.t1053.005"],
            "mitre_ids": ["T1053.005"],
            "tactic": "Persistence",
        },
        {
            "name": "wmi_remote_execution",
            "title": "WMI Used for Remote Code Execution",
            "severity": "high",
            "tags": ["attack.execution", "attack.lateral_movement", "attack.t1047"],
            "mitre_ids": ["T1047"],
            "tactic": "Execution",
        },
        {
            "name": "kerberoasting_spn_request",
            "title": "Kerberoasting — Suspicious SPN Ticket Request",
            "severity": "high",
            "tags": ["attack.credential_access", "attack.t1558.003"],
            "mitre_ids": ["T1558.003"],
            "tactic": "Credential Access",
        },
    ]
    for rule in rules:
        rule["rule_id"] = str(uuid4())
        rule["rule_yaml"] = (
            f"title: {rule['title']}\n"
            f"status: stable\n"
            f"tags:\n" +
            "".join(f"  - {t}\n" for t in rule["tags"]) +
            "detection:\n  selection:\n    EventID: 4624\n  condition: selection"
        )
        rule["enabled"] = True
    return rules


RULE_LIBRARY: list[dict] = _build_rule_library()


# ---------------------------------------------------------------------------
# Weighted random helpers
# ---------------------------------------------------------------------------

_SEVERITY_CHOICES = [
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFORMATIONAL,
]
_SEVERITY_WEIGHTS = [10, 20, 35, 25, 10]

_STATUS_CHOICES = [
    AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.ESCALATED,
    AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE,
]
_STATUS_WEIGHTS = [25, 25, 20, 20, 10]

_INCIDENT_STATUS_CHOICES = list(IncidentStatus)
_INCIDENT_STATUS_WEIGHTS = [30, 25, 20, 20, 5]   # open, in_review, contained, resolved, fp


def _rand_severity() -> Severity:
    return random.choices(_SEVERITY_CHOICES, _SEVERITY_WEIGHTS, k=1)[0]


def _rand_alert_status() -> AlertStatus:
    return random.choices(_STATUS_CHOICES, _STATUS_WEIGHTS, k=1)[0]


def _rand_incident_status() -> IncidentStatus:
    return random.choices(_INCIDENT_STATUS_CHOICES, _INCIDENT_STATUS_WEIGHTS, k=1)[0]


def _rand_timestamp(force_recent: bool = False) -> datetime:
    """Return a UTC timestamp spread over the last 30 days.

    ~35 % of calls return a timestamp within the last 24 h so that
    dashboard charts (which aggregate the last 24 h) always have data.

    Args:
        force_recent: If True, always return a timestamp in the last 24 h.

    Returns:
        Timezone-aware UTC datetime.
    """
    now = datetime.now(tz=timezone.utc)
    if force_recent or random.random() < 0.35:
        return now - timedelta(hours=random.uniform(0, 23), minutes=random.uniform(0, 59))
    return now - timedelta(
        days=random.uniform(1, 30),
        hours=random.uniform(0, 23),
        minutes=random.uniform(0, 59),
    )


# ---------------------------------------------------------------------------
# Sigma rules
# ---------------------------------------------------------------------------


def generate_fake_sigma_rules() -> list[dict]:
    """Return the rule library list (suitable for DB seeding)."""
    return RULE_LIBRARY


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


def generate_fake_event(event_id: UUID | None = None) -> Event:
    """Generate a single realistic canonical Event.

    Args:
        event_id: UUID to use; generated if None.

    Returns:
        A valid ``Event`` schema.
    """
    host = random.choice(_HOSTS)
    user = random.choice(_USERS)
    src_ip = random.choice(_SOURCE_IPS)
    ts = _rand_timestamp()

    return Event(
        event_id=event_id or uuid4(),
        timestamp=ts,
        ingested_at=ts + timedelta(seconds=random.randint(1, 10)),
        log_source=random.choice(_LOG_SOURCES),
        event_category=random.choice([
            "process_creation", "authentication", "network_connection",
            "file_access", "registry_modification", "scheduled_task",
        ]),
        event_type=random.choice([
            "logon_failure", "process_started", "network_tcp_connection",
            "file_written", "registry_key_set", "task_registered",
        ]),
        action=random.choice(["created", "modified", "deleted", "accessed", "failed"]),
        outcome=random.choice(["success", "failure", "unknown"]),
        severity=_rand_severity(),
        host=host,
        host_ip=_HOST_IPS.get(host),
        source_ip=src_ip,
        user=user,
        raw_payload={
            "user": user,
            "host": host,
            "src_ip": src_ip,
            "process": random.choice([
                "powershell.exe", "cmd.exe", "svchost.exe",
                "rundll32.exe", "mshta.exe", "wmic.exe", "lsass.exe",
            ]),
            "parent_process": random.choice(["explorer.exe", "services.exe", "winlogon.exe"]),
            "command_line": random.choice([
                "powershell.exe -NoProfile -EncodedCommand SGVsbG8=",
                "cmd.exe /c net user /domain",
                "wmic process call create calc.exe",
                "schtasks /create /tn UpdateTask /sc daily",
                "rundll32.exe javascript:...",
            ]),
        },
    )


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


def generate_fake_alert(
    event_id: UUID,
    rule: dict,
    entity_type: EntityType,
    entity_value: str,
    source_ip: str | None = None,
    timestamp: datetime | None = None,
) -> Alert:
    """Generate an Alert that reflects the actual matched rule.

    Args:
        event_id: ID of the triggering Event.
        rule: A rule dict from ``RULE_LIBRARY`` — name, title, tags, etc.
            are taken from this dict (not hardcoded).
        entity_type: Entity the alert was raised against.
        entity_value: Value of that entity.
        source_ip: Optional source IP to attach to the alert.
        timestamp: Use this timestamp; random if None.

    Returns:
        A valid ``Alert`` schema.
    """
    ts = timestamp or _rand_timestamp()
    status = _rand_alert_status()
    # updated_at lags created_at by a realistic triage window
    updated_at = ts + timedelta(minutes=random.randint(5, 480)) if status != AlertStatus.NEW else ts

    return Alert(
        alert_id=uuid4(),
        event_id=event_id,
        rule_id=rule["rule_id"],
        rule_match=SigmaRuleMatch(
            rule_id=UUID(rule["rule_id"]),
            rule_name=rule["name"],
            rule_title=rule["title"],
            rule_severity=Severity(rule["severity"]),
            tags=rule["tags"],
            matched_fields={
                "entity": entity_value,
                "tactic": rule["tactic"],
                "src_ip": source_ip or random.choice(_SOURCE_IPS),
            },
            rule_version="1.0.0",
            mitre_technique_ids=rule["mitre_ids"],
        ),
        entity_type=entity_type,
        entity_value=entity_value,
        source_ips=[source_ip] if source_ip else [random.choice(_SOURCE_IPS)],
        severity=_rand_severity(),
        status=status,
        acknowledged_by=random.choice(["jsmith", "aprovost", "r.chen", None, None, None]),
        created_at=ts,
        updated_at=updated_at,
    )


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

_INCIDENT_TITLE_TEMPLATES: dict[str, list[str]] = {
    "intrusion": [
        "Unauthorised Access Cluster — {entity}",
        "Active Intrusion: Lateral Movement from {entity}",
        "Multi-stage Intrusion Attempt on {entity}",
    ],
    "malware": [
        "Malware Infection Detected — {entity}",
        "Trojan Activity Cluster: {entity}",
        "Malicious Process Execution on {entity}",
    ],
    "ransomware": [
        "Ransomware Precursor Activity — {entity}",
        "Suspected Ransomware Deployment: {entity}",
        "Mass Encryption Cluster on {entity}",
    ],
    "data_exfiltration": [
        "Data Exfiltration Cluster — {entity}",
        "Sensitive Data Transfer Anomaly: {entity}",
        "DNS Tunnelling Exfiltration from {entity}",
    ],
    "lateral_movement": [
        "Lateral Movement Campaign — {entity}",
        "SMB-based Pivoting Detected: {entity}",
        "Credential Relay Attack Cluster: {entity}",
    ],
    "privilege_escalation": [
        "Privilege Escalation Cluster — {entity}",
        "Token Manipulation Campaign: {entity}",
        "Admin Access Abuse on {entity}",
    ],
    "credential_access": [
        "Credential Harvesting Cluster — {entity}",
        "LSASS Dumping Campaign: {entity}",
        "Brute-force Credential Spray: {entity}",
    ],
    "command_and_control": [
        "C2 Beaconing Cluster — {entity}",
        "Periodic Outbound C2 Traffic: {entity}",
        "Remote Access Trojan Activity: {entity}",
    ],
    "denial_of_service": [
        "DoS Attack Cluster — {entity}",
        "Resource Exhaustion Detected: {entity}",
        "Flood Traffic from {entity}",
    ],
    "insider_threat": [
        "Insider Threat Indicators — {entity}",
        "Anomalous Data Access: {entity}",
        "Off-hours Privileged Activity: {entity}",
    ],
    "policy_violation": [
        "Policy Violation Cluster — {entity}",
        "Unauthorised Software Execution: {entity}",
        "Shadow IT Detection: {entity}",
    ],
    "unknown": [
        "Suspicious Activity Cluster — {entity}",
        "Anomalous Behaviour Detected: {entity}",
        "Correlated Alerts: {entity}",
    ],
}

_INVESTIGATION_SUMMARIES = [
    (
        "A threat actor gained initial access via a spear-phishing email containing a malicious macro. "
        "PowerShell was used to download and execute a second-stage payload. Lateral movement was detected "
        "across {n} hosts using pass-the-hash. No confirmed data exfiltration at this time."
    ),
    (
        "Ransomware precursor activity identified: the attacker performed credential harvesting using "
        "Mimikatz before attempting to deploy an encryption payload. Affected systems isolated. "
        "Backups confirmed intact; recovery is underway."
    ),
    (
        "A compromised service account was used to enumerate Active Directory and map network shares. "
        "DNS tunnelling traffic to an external C2 server was detected and blocked by the firewall. "
        "The account has been disabled and credentials rotated."
    ),
    (
        "Insider threat indicators detected: a contractor account accessed sensitive financial records "
        "outside business hours and attempted to exfiltrate data via USB. "
        "HR and Legal have been notified."
    ),
    (
        "Automated exploitation of a known vulnerability in the web application was detected. "
        "The attacker attempted SQL injection followed by remote code execution. "
        "The exploit was blocked; patch deployment is scheduled."
    ),
    (
        "Kerberoasting attack detected: multiple SPN ticket requests were made from a workstation "
        "that does not normally query the domain controller. "
        "Affected service accounts have had their passwords reset."
    ),
    (
        "WMI-based remote code execution was used to move laterally from a compromised workstation "
        "to two production servers. Endpoint isolation has been applied and forensic imaging is in progress."
    ),
    (
        "Mass file encryption detected on a file server: over 2,000 files modified within 90 seconds. "
        "The affected server has been isolated. Incident classified as ransomware deployment. "
        "Business continuity plan activated."
    ),
]


def generate_fake_incident(
    entity_type: EntityType,
    entity_value: str,
    alerts: list[Alert],
) -> Incident:
    """Generate a realistic Incident correlated from a set of Alerts.

    Args:
        entity_type: Entity type shared by all ``alerts``.
        entity_value: Entity value shared by all ``alerts``.
        alerts: Non-empty list of correlated Alerts.

    Returns:
        A valid ``Incident`` schema.

    Raises:
        ValueError: ``alerts`` is empty.
    """
    if not alerts:
        raise ValueError(
            f"generate_fake_incident: alerts must be non-empty "
            f"for entity ({entity_type}, {entity_value})."
        )

    incident_type = random.choice(list(IncidentType))
    type_key = incident_type.value.lower()
    templates = _INCIDENT_TITLE_TEMPLATES.get(type_key, _INCIDENT_TITLE_TEMPLATES["unknown"])
    title = random.choice(templates).format(entity=entity_value)

    # Derive MITRE techniques from the correlated alerts (deduplicated)
    seen_ids: set[str] = set()
    mitre_techniques: list[MitreTechnique] = []
    for alert in alerts:
        for tid in (alert.rule_match.mitre_technique_ids or []):
            if tid not in seen_ids:
                seen_ids.add(tid)
                mitre_techniques.append(
                    MitreTechnique(
                        technique_id=tid,
                        technique_name=alert.rule_match.tags[0] if alert.rule_match.tags else tid,
                        tactic_names=[alert.rule_match.matched_fields.get("tactic", "Unknown")],
                    )
                )

    ioc_results = [
        IocReputationResult(
            ioc_value=random.choice([v for v, _ in _IOC_VALUES]),
            ioc_type=random.choice(list(IocType)),
            source="virustotal",
            is_malicious=random.random() > 0.3,
            malicious_votes=random.randint(20, 65),
            total_votes=72,
            malicious_ratio=round(random.uniform(0.4, 0.95), 3),
            fetched_at=datetime.now(tz=timezone.utc),
        )
        for _ in range(random.randint(1, 3))
    ]

    risk_score_val = random.randint(35, 98)
    risk_score = RiskScore(
        score=risk_score_val,
        level=RiskLevel.CRITICAL if risk_score_val >= 80 else
              RiskLevel.HIGH if risk_score_val >= 60 else
              RiskLevel.MEDIUM if risk_score_val >= 40 else RiskLevel.LOW,
        severity_weight=random.randint(15, 40),
        ioc_weight=random.randint(10, 30),
        mitre_weight=random.randint(10, 25),
        volume_weight=random.randint(5, 20),
        scored_at=datetime.now(tz=timezone.utc),
        explanation="Composite score from severity, IOC reputation, MITRE coverage, and alert volume.",
    )

    created_at = min((a.created_at for a in alerts), default=datetime.now(tz=timezone.utc))

    return Incident(
        incident_id=uuid4(),
        title=title,
        description=(
            f"Correlated cluster of {len(alerts)} alert(s) against "
            f"{entity_type.value} '{entity_value}'. "
            f"Incident type: {incident_type.value}."
        ),
        incident_type=incident_type,
        severity=_rand_severity(),
        status=_rand_incident_status(),
        entity_type=entity_type,
        entity_value=entity_value,
        alert_ids=[a.alert_id for a in alerts],
        event_count=len(alerts) + random.randint(0, 5),
        mitre_techniques=mitre_techniques or [
            MitreTechnique(technique_id="T1059", technique_name="Command and Scripting Interpreter")
        ],
        ioc_results=ioc_results,
        risk_score=risk_score,
        risk_level=risk_score.level,
        enriched_at=datetime.now(tz=timezone.utc),
        created_at=created_at,
        updated_at=created_at + timedelta(hours=random.randint(0, 48)),
        assigned_to=random.choice(["jsmith", "aprovost", "r.chen", None]),
        tags=random.sample(
            ["lateral-movement", "credential-theft", "c2", "phishing",
             "ransomware", "insider-threat", "exfiltration", "privilege-escalation"],
            k=random.randint(1, 3),
        ),
    )


# ---------------------------------------------------------------------------
# IOC reputation cache
# ---------------------------------------------------------------------------


def generate_fake_ioc_reputation(ioc_value: str, ioc_type: IocType) -> dict:
    """Generate a realistic IOC reputation cache entry.

    Args:
        ioc_value: The IOC string.
        ioc_type: IOC type.

    Returns:
        Dict ready for ``IocReputationCacheORM``.
    """
    is_malicious = random.random() > 0.4
    malicious_votes = random.randint(30, 70) if is_malicious else random.randint(0, 5)
    total_votes = 72

    return {
        "cache_id": uuid4(),
        "ioc_value": ioc_value,
        "ioc_type": ioc_type.value,
        "source": "virustotal",
        "is_malicious": is_malicious,
        "malicious_votes": malicious_votes,
        "total_votes": total_votes,
        "malicious_ratio": round(malicious_votes / total_votes, 3),
        "threat_labels": random.sample(["trojan", "ransomware", "spyware", "adware", "backdoor"], k=2)
                         if is_malicious else [],
        "raw_response": {"last_analysis_date": datetime.now(tz=timezone.utc).isoformat()},
        "fetched_at": datetime.now(tz=timezone.utc),
        "expires_at": datetime.now(tz=timezone.utc) + timedelta(hours=24),
    }


# ---------------------------------------------------------------------------
# KB documents
# ---------------------------------------------------------------------------

_KB_TEMPLATES = [
    {"title": "T1059.001 — PowerShell Execution", "doc_type": DocumentType.MITRE,
     "content": "Adversaries abuse PowerShell to perform discovery, lateral movement, and code execution. "
                "Common indicators include encoded command-line arguments and unusual parent processes."},
    {"title": "T1003.001 — LSASS Memory Dumping", "doc_type": DocumentType.MITRE,
     "content": "Credential dumping from LSASS memory is used to obtain account login information. "
                "Tools such as Mimikatz and ProcDump are commonly used for this technique."},
    {"title": "T1486 — Data Encrypted for Impact", "doc_type": DocumentType.MITRE,
     "content": "Ransomware actors encrypt files to extort victims. Detection relies on file rename rates, "
                "volume shadow copy deletion, and mass write activity to known extensions."},
    {"title": "LockBit 3.0 Threat Report", "doc_type": DocumentType.INTEL_NOTE,
     "content": "LockBit 3.0 (LockBit Black) is a RaaS group known for high-speed encryption and double extortion. "
                "Initial access commonly via RDP brute-force or phishing. Exfiltration precedes encryption."},
    {"title": "Incident Response Playbook — Ransomware", "doc_type": DocumentType.PLAYBOOK,
     "content": "1. Isolate affected hosts. 2. Preserve forensic evidence. 3. Identify patient zero. "
                "4. Determine encryption scope. 5. Restore from clean backups. 6. Notify stakeholders."},
    {"title": "T1071.001 — Web Protocol C2 Beaconing", "doc_type": DocumentType.MITRE,
     "content": "Adversaries use HTTP/S for C2 communications to blend with legitimate traffic. "
                "Periodic beaconing with consistent intervals is a key indicator."},
    {"title": "Incident Response Playbook — Credential Theft", "doc_type": DocumentType.PLAYBOOK,
     "content": "1. Identify compromised accounts. 2. Force password resets. "
                "3. Enable MFA. 4. Review access logs. 5. Hunt for lateral movement."},
]


def generate_embedding(dim: int = 384) -> list[float]:
    """Generate a normalised random embedding vector.

    Args:
        dim: Vector dimension.

    Returns:
        Normalised float list (JSONB-serialisable).
    """
    vec = np.random.randn(dim).astype(np.float32)
    vec /= np.linalg.norm(vec) + 1e-8
    return vec.tolist()


def generate_fake_kb_document(embedding_dim: int = 384) -> dict:
    """Generate a KB document with embedding.

    Args:
        embedding_dim: Vector dimension.

    Returns:
        Dict ready for ``KnowledgeDocumentORM``.
    """
    doc = random.choice(_KB_TEMPLATES)
    now = datetime.now(tz=timezone.utc)
    return {
        "document_id": uuid4(),
        "document_type": doc["doc_type"].value,
        "title": doc["title"],
        "content": doc["content"],
        "source_metadata": {"source": "mitre" if doc["doc_type"] == DocumentType.MITRE else "playbook", "url": "https://attack.mitre.org"},
        "embedding": generate_embedding(embedding_dim),
        "created_at": now,
        "updated_at": now,
    }


# ---------------------------------------------------------------------------
# Investigations
# ---------------------------------------------------------------------------


def generate_fake_investigation(incident_id: UUID, severity: str = "high") -> dict:
    """Generate a varied Phase 2 investigation result.

    Args:
        incident_id: ID of the incident.
        severity: Severity string from the Incident.

    Returns:
        Dict ready for ``InvestigationORM``.
    """
    now = datetime.now(tz=timezone.utc)
    n_hosts = random.randint(2, 5)
    summary = random.choice(_INVESTIGATION_SUMMARIES).format(n=n_hosts)

    timeline = [
        {
            "sequence": i + 1,
            "timestamp": (now - timedelta(hours=random.randint(1, 72))).isoformat(),
            "event_type": random.choice([
                "initial_access", "execution", "persistence",
                "privilege_escalation", "lateral_movement", "exfiltration",
            ]),
            "description": random.choice([
                f"Malicious process spawned on {random.choice(_HOSTS)}",
                f"Credential access attempt by {random.choice(_USERS)}",
                f"Network connection to {random.choice(_DOMAINS)}",
                f"Registry modification detected on {random.choice(_HOSTS)}",
                f"Scheduled task created by {random.choice(_USERS)}",
            ]),
            "entity": random.choice(_HOSTS),
            "mitre_technique_id": random.choice(["T1059.001", "T1003.001", "T1021.002", "T1486", "T1071.001"]),
            "mitre_technique_name": random.choice(["PowerShell", "LSASS Dump", "SMB", "Ransomware", "C2"]),
            "confidence": round(random.uniform(0.6, 0.97), 2),
            "supporting_alert_ids": [],
        }
        for i in range(random.randint(3, 6))
    ]

    return {
        "investigation_id": uuid4(),
        "incident_id": incident_id,
        "severity": severity,
        "summary": summary,
        "executive_summary": (
            f"Security incident classified as {severity} severity. "
            "Containment measures applied. Ongoing forensic analysis in progress. "
            "No evidence of successful data exfiltration confirmed at this time."
        ),
        "timeline": timeline,
        "root_cause": random.choice([
            "Initial access via phishing email with malicious macro attachment.",
            "Exploitation of unpatched vulnerability in internet-facing service.",
            "Compromised vendor credentials used for initial access.",
            "Insider with elevated privileges performed unauthorised actions.",
            "Brute-force attack against RDP endpoint with weak credentials.",
        ]),
        "risk_level": random.choice(["medium", "high", "critical"]),
        "risk_narrative": (
            "The observed TTPs indicate a sophisticated threat actor with "
            "clear objectives. Risk is elevated due to the proximity of "
            "affected systems to sensitive data repositories."
        ),
        "immediate_threats": random.sample([
            "Active lateral movement in progress",
            "Credential theft tools detected in memory",
            "C2 channel still active — not yet blocked",
            "Ransomware payload staged but not yet executed",
            "Sensitive data accessible from compromised account",
        ], k=random.randint(1, 3)),
        "recommendations": [
            {"priority": 1, "action": "Isolate affected hosts immediately",
             "rationale": "Prevent further lateral movement.", "effort": "low", "owner": "IR Team"},
            {"priority": 2, "action": "Reset all privileged account credentials",
             "rationale": "Eliminate persistence via stolen credentials.", "effort": "medium", "owner": "IT Ops"},
            {"priority": 3, "action": "Apply missing security patches",
             "rationale": "Close the vulnerability used for initial access.", "effort": "high", "owner": "IT Ops"},
        ],
        "confidence_score": round(random.uniform(0.65, 0.97), 2),
        "mitre_technique_ids": random.sample(
            ["T1059.001", "T1003.001", "T1021.002", "T1486", "T1071.001",
             "T1547.001", "T1134.001", "T1048.003", "T1566.001", "T1558.003"],
            k=random.randint(2, 5),
        ),
        "affected_assets": random.sample(_HOSTS, k=random.randint(1, 4)),
        "llm_provider": "groq",
        "investigated_at": now,
    }


# ---------------------------------------------------------------------------
# Dataset builder
# ---------------------------------------------------------------------------


def generate_fake_dataset(
    num_events: int = 30,
    num_incidents: int = 8,
    embedding_dim: int = 384,
) -> dict[str, list[Any]]:
    """Generate a complete, realistic fake dataset for all 7 tables.

    Args:
        num_events: Number of events to generate (alerts per event: 1–3).
        num_incidents: Upper bound on incidents (capped by distinct entity groups).
        embedding_dim: Embedding vector dimension.

    Returns:
        Dict mapping table names to lists of records.
    """
    sigma_rules = generate_fake_sigma_rules()

    # Events — spread over 30 days
    events = [generate_fake_event() for _ in range(num_events)]

    # Alerts — each event triggers 1–3 rules; each alert uses the actual rule data
    alerts: list[Alert] = []
    for event in events:
        for _ in range(random.randint(1, 3)):
            rule = random.choice(sigma_rules)
            entity_type_str, entity_value = random.choice([
                ("user", u) for u in random.sample(_USERS, 4)
            ] + [
                ("host", h) for h in random.sample(_HOSTS, 4)
            ] + [
                ("source_ip", ip) for ip in random.sample(_SOURCE_IPS, 4)
            ] + [
                ("domain", d) for d in random.sample(_DOMAINS, 3)
            ])
            alert = generate_fake_alert(
                event_id=event.event_id,
                rule=rule,
                entity_type=EntityType(entity_type_str),
                entity_value=entity_value,
                source_ip=random.choice(_SOURCE_IPS),
                timestamp=event.timestamp,
            )
            alerts.append(alert)

    # Incidents — group alerts by entity, pick top N groups
    alerts_by_entity: dict[tuple[str, str], list[Alert]] = defaultdict(list)
    for alert in alerts:
        alerts_by_entity[(alert.entity_type.value, alert.entity_value)].append(alert)

    # Prefer entities with more alerts (more realistic correlation)
    eligible = sorted(alerts_by_entity.keys(), key=lambda k: -len(alerts_by_entity[k]))
    random.shuffle(eligible[:num_incidents])

    incidents: list[Incident] = []
    for entity_type_str, entity_value in eligible[:num_incidents]:
        entity_alerts = alerts_by_entity[(entity_type_str, entity_value)]
        incidents.append(generate_fake_incident(
            entity_type=EntityType(entity_type_str),
            entity_value=entity_value,
            alerts=entity_alerts,
        ))

    ioc_cache = [generate_fake_ioc_reputation(v, t) for v, t in _IOC_VALUES]
    kb_documents = [generate_fake_kb_document(embedding_dim) for _ in _KB_TEMPLATES]
    investigations = [
        generate_fake_investigation(inc.incident_id, severity=inc.severity.value)
        for inc in incidents
    ]

    return {
        "sigma_rules": sigma_rules,
        "events": [e.model_dump(mode="json") for e in events],
        "alerts": [a.model_dump(mode="json") for a in alerts],
        "incidents": [i.model_dump(mode="json") for i in incidents],
        "ioc_reputation_cache": ioc_cache,
        "kb_documents": kb_documents,
        "investigations": investigations,
    }