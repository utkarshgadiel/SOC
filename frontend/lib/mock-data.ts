// Static mock data for the Sentinel SOC console.
// In a real deployment this would be replaced by SIEM / SOAR API calls.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type AlertStatus = "new" | "triaging" | "escalated" | "closed" | "false_positive";
export type IncidentStatus = "open" | "investigating" | "contained" | "resolved" | "closed";

export interface Analyst {
  id: string;
  name: string;
  initials: string;
  role: string;
  online: boolean;
}

export const analysts: Analyst[] = [
  { id: "a1", name: "Priya Nair", initials: "PN", role: "Tier 2 Analyst", online: true },
  { id: "a2", name: "Marcus Webb", initials: "MW", role: "Tier 3 Analyst", online: true },
  { id: "a3", name: "Sofia Lindqvist", initials: "SL", role: "Incident Lead", online: false },
  { id: "a4", name: "Jonah Okafor", initials: "JO", role: "Tier 1 Analyst", online: true },
  { id: "a5", name: "Rae Chen", initials: "RC", role: "Threat Hunter", online: false },
];

export interface AlertItem {
  id: string;
  title: string;
  severity: Severity;
  status: AlertStatus;
  ruleName: string;
  sourceIp: string;
  destIp: string;
  asset: string;
  mitreTactic: string;
  mitreTechnique: string;
  timestamp: string; // ISO
  analystId: string | null;
}

export const alerts: AlertItem[] = [
  { id: "ALT-30192", title: "Multiple failed admin logins followed by success", severity: "critical", status: "escalated", ruleName: "Brute Force → Success Correlation", sourceIp: "185.220.101.7", destIp: "10.0.4.12", asset: "auth-gateway-02", mitreTactic: "Credential Access", mitreTechnique: "T1110 Brute Force", timestamp: "2026-06-18T07:42:00Z", analystId: "a2" },
  { id: "ALT-30191", title: "Outbound traffic to known C2 infrastructure", severity: "critical", status: "triaging", ruleName: "Threat Intel Match — C2 Beacon", sourceIp: "10.0.2.41", destIp: "194.59.305.12", asset: "fin-app-03", mitreTactic: "Command and Control", mitreTechnique: "T1071 App Layer Protocol", timestamp: "2026-06-18T07:18:00Z", analystId: "a1" },
  { id: "ALT-30188", title: "PowerShell encoded command execution", severity: "high", status: "triaging", ruleName: "Suspicious PowerShell Execution", sourceIp: "10.0.1.18", destIp: "—", asset: "ws-finance-114", mitreTactic: "Execution", mitreTechnique: "T1059.001 PowerShell", timestamp: "2026-06-18T06:55:00Z", analystId: "a4" },
  { id: "ALT-30185", title: "New OAuth grant with mail read/send scope", severity: "high", status: "new", ruleName: "Suspicious OAuth Consent", sourceIp: "203.0.113.44", destIp: "—", asset: "m365-tenant", mitreTactic: "Persistence", mitreTechnique: "T1098.003 Cloud Account", timestamp: "2026-06-18T06:40:00Z", analystId: null },
  { id: "ALT-30182", title: "Lateral movement via SMB to domain controller", severity: "critical", status: "escalated", ruleName: "Unusual SMB Session to DC", sourceIp: "10.0.3.77", destIp: "10.0.0.4", asset: "dc-primary", mitreTactic: "Lateral Movement", mitreTechnique: "T1021.002 SMB/Windows Admin Shares", timestamp: "2026-06-18T06:12:00Z", analystId: "a2" },
  { id: "ALT-30179", title: "Mass file rename with .lock extension", severity: "critical", status: "escalated", ruleName: "Ransomware Behavior — Mass Encryption", sourceIp: "—", destIp: "—", asset: "file-srv-01", mitreTactic: "Impact", mitreTechnique: "T1486 Data Encrypted for Impact", timestamp: "2026-06-18T05:58:00Z", analystId: "a3" },
  { id: "ALT-30176", title: "Disabled Windows Defender via registry", severity: "high", status: "triaging", ruleName: "Security Tool Tampering", sourceIp: "10.0.1.55", destIp: "—", asset: "ws-eng-027", mitreTactic: "Defense Evasion", mitreTechnique: "T1562.001 Disable Tools", timestamp: "2026-06-18T05:30:00Z", analystId: "a4" },
  { id: "ALT-30171", title: "Port scan against DMZ subnet", severity: "medium", status: "new", ruleName: "Network Reconnaissance", sourceIp: "45.155.205.18", destIp: "10.0.5.0/24", asset: "dmz-fw-01", mitreTactic: "Reconnaissance", mitreTechnique: "T1595 Active Scanning", timestamp: "2026-06-18T05:05:00Z", analystId: null },
  { id: "ALT-30166", title: "Impossible travel: login from two countries in 4 min", severity: "high", status: "triaging", ruleName: "Identity Protection — Impossible Travel", sourceIp: "91.243.88.10", destIp: "—", asset: "okta-tenant", mitreTactic: "Initial Access", mitreTechnique: "T1078 Valid Accounts", timestamp: "2026-06-18T04:48:00Z", analystId: "a1" },
  { id: "ALT-30159", title: "Macro-enabled document spawned cmd.exe", severity: "high", status: "closed", ruleName: "Office Macro → Shell Spawn", sourceIp: "—", destIp: "—", asset: "ws-sales-066", mitreTactic: "Execution", mitreTechnique: "T1204.002 Malicious File", timestamp: "2026-06-18T03:55:00Z", analystId: "a4" },
  { id: "ALT-30151", title: "DNS query volume spike to single domain", severity: "medium", status: "false_positive", ruleName: "DNS Tunneling Heuristic", sourceIp: "10.0.1.92", destIp: "—", asset: "ws-hr-008", mitreTactic: "Exfiltration", mitreTechnique: "T1048 Exfil Over Alternative Protocol", timestamp: "2026-06-18T03:20:00Z", analystId: "a5" },
  { id: "ALT-30144", title: "Privilege escalation via token impersonation", severity: "critical", status: "escalated", ruleName: "Token Theft Heuristic", sourceIp: "10.0.2.61", destIp: "10.0.0.4", asset: "app-srv-12", mitreTactic: "Privilege Escalation", mitreTechnique: "T1134 Access Token Manipulation", timestamp: "2026-06-18T02:47:00Z", analystId: "a2" },
  { id: "ALT-30138", title: "Suspicious scheduled task created", severity: "medium", status: "triaging", ruleName: "Persistence via Scheduled Task", sourceIp: "10.0.1.30", destIp: "—", asset: "ws-it-002", mitreTactic: "Persistence", mitreTechnique: "T1053.005 Scheduled Task", timestamp: "2026-06-18T02:10:00Z", analystId: "a4" },
  { id: "ALT-30129", title: "Login attempt from Tor exit node", severity: "low", status: "new", ruleName: "Anonymizer Network Match", sourceIp: "199.87.154.255", destIp: "10.0.4.12", asset: "vpn-gateway", mitreTactic: "Initial Access", mitreTechnique: "T1090.003 Multi-hop Proxy", timestamp: "2026-06-18T01:35:00Z", analystId: null },
  { id: "ALT-30121", title: "Unusual data volume exfil to personal cloud storage", severity: "high", status: "triaging", ruleName: "DLP — Cloud Storage Upload", sourceIp: "10.0.1.74", destIp: "—", asset: "ws-legal-019", mitreTactic: "Exfiltration", mitreTechnique: "T1567.002 Exfil to Cloud Storage", timestamp: "2026-06-18T00:58:00Z", analystId: "a1" },
  { id: "ALT-30113", title: "Antivirus signature match: Cobalt Strike beacon", severity: "critical", status: "closed", ruleName: "Known Malware Signature", sourceIp: "10.0.3.19", destIp: "—", asset: "ws-eng-044", mitreTactic: "Command and Control", mitreTechnique: "T1071.001 Web Protocols", timestamp: "2026-06-17T23:40:00Z", analystId: "a5" },
  { id: "ALT-30108", title: "Firewall rule modified outside change window", severity: "medium", status: "new", ruleName: "Config Drift — Firewall ACL", sourceIp: "10.0.0.9", destIp: "—", asset: "edge-fw-02", mitreTactic: "Defense Evasion", mitreTechnique: "T1562.004 Disable/Modify Firewall", timestamp: "2026-06-17T22:51:00Z", analystId: null },
  { id: "ALT-30102", title: "Repeated SSH key auth failures", severity: "low", status: "false_positive", ruleName: "SSH Auth Failure Threshold", sourceIp: "10.0.6.5", destIp: "10.0.2.4", asset: "bastion-01", mitreTactic: "Credential Access", mitreTechnique: "T1110.001 Password Guessing", timestamp: "2026-06-17T22:05:00Z", analystId: "a5" },
  { id: "ALT-30095", title: "New local admin account created", severity: "high", status: "triaging", ruleName: "Account Manipulation — Local Admin", sourceIp: "10.0.1.18", destIp: "—", asset: "ws-finance-114", mitreTactic: "Persistence", mitreTechnique: "T1136.001 Local Account", timestamp: "2026-06-17T21:30:00Z", analystId: "a4" },
  { id: "ALT-30088", title: "Web shell file written to public directory", severity: "critical", status: "escalated", ruleName: "Web Shell Detection", sourceIp: "10.0.2.41", destIp: "—", asset: "web-srv-07", mitreTactic: "Persistence", mitreTechnique: "T1505.003 Web Shell", timestamp: "2026-06-17T20:44:00Z", analystId: "a2" },
];

export interface TimelineEvent {
  time: string;
  actor: string;
  action: string;
  detail: string;
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  category: string;
  assigneeId: string;
  createdAt: string;
  updatedAt: string;
  slaHoursRemaining: number;
  affectedAssets: string[];
  relatedAlertIds: string[];
  summary: string;
  mitreTactics: string[];
  tags: string[];
  timeline: TimelineEvent[];
  iocs: { type: string; value: string; verdict: "malicious" | "suspicious" | "benign" }[];
}

export const incidents: Incident[] = [
  {
    id: "INC-2114",
    title: "Ransomware deployment on file-srv-01",
    severity: "critical",
    status: "investigating",
    category: "Ransomware",
    assigneeId: "a3",
    createdAt: "2026-06-18T05:59:00Z",
    updatedAt: "2026-06-18T07:50:00Z",
    slaHoursRemaining: 1.5,
    affectedAssets: ["file-srv-01", "backup-srv-02", "ws-finance-114"],
    relatedAlertIds: ["ALT-30179", "ALT-30176", "ALT-30144"],
    summary:
      "Mass file encryption detected on the primary finance file share approximately one minute after Windows Defender was disabled on the same host. Lateral movement to the domain controller followed shortly after via token impersonation, suggesting a coordinated, multi-stage intrusion rather than an isolated malware execution.",
    mitreTactics: ["Defense Evasion", "Privilege Escalation", "Impact"],
    tags: ["ransomware", "finance", "domain-controller"],
    timeline: [
      { time: "2026-06-18T05:30:00Z", actor: "EDR", action: "Detection", detail: "Windows Defender real-time protection disabled via registry on ws-eng-027." },
      { time: "2026-06-18T05:58:00Z", actor: "SIEM", action: "Detection", detail: "Mass file rename to .lock extension observed on file-srv-01 (1,840 files / 90s)." },
      { time: "2026-06-18T06:04:00Z", actor: "Jonah Okafor", action: "Triage", detail: "Confirmed encryption activity, isolated file-srv-01 from the network." },
      { time: "2026-06-18T06:12:00Z", actor: "SIEM", action: "Detection", detail: "Unusual SMB session opened from ws-finance-114 to dc-primary." },
      { time: "2026-06-18T06:47:00Z", actor: "SIEM", action: "Detection", detail: "Token impersonation heuristic fired on app-srv-12." },
      { time: "2026-06-18T07:10:00Z", actor: "Sofia Lindqvist", action: "Escalation", detail: "Incident escalated to Tier 3, backup integrity check initiated on backup-srv-02." },
      { time: "2026-06-18T07:50:00Z", actor: "Marcus Webb", action: "Containment", detail: "Disabled compromised service account svc-backup-sync pending credential rotation." },
    ],
    iocs: [
      { type: "SHA256", value: "8f3e1c...a920d4", verdict: "malicious" },
      { type: "IP", value: "194.59.305.12", verdict: "malicious" },
      { type: "Domain", value: "update-cdn-sync.net", verdict: "suspicious" },
      { type: "Registry Key", value: "HKLM\\...\\Windows Defender\\DisableAntiSpyware", verdict: "malicious" },
    ],
  },
  {
    id: "INC-2113",
    title: "Suspected C2 beacon from finance application tier",
    severity: "critical",
    status: "open",
    category: "Command & Control",
    assigneeId: "a1",
    createdAt: "2026-06-18T07:18:00Z",
    updatedAt: "2026-06-18T07:45:00Z",
    slaHoursRemaining: 3,
    affectedAssets: ["fin-app-03"],
    relatedAlertIds: ["ALT-30191"],
    summary:
      "fin-app-03 has been observed making periodic outbound connections to an IP address flagged by threat intelligence as Cobalt Strike infrastructure. Beacon interval is consistent with a 60-second jitter pattern.",
    mitreTactics: ["Command and Control"],
    tags: ["c2", "beaconing", "finance"],
    timeline: [
      { time: "2026-06-18T07:18:00Z", actor: "SIEM", action: "Detection", detail: "Threat intel match on outbound connection to 194.59.305.12." },
      { time: "2026-06-18T07:25:00Z", actor: "Priya Nair", action: "Triage", detail: "Pulled netflow for fin-app-03, confirmed 14 connections over 20 minutes." },
      { time: "2026-06-18T07:45:00Z", actor: "Priya Nair", action: "Note", detail: "Awaiting EDR process tree before isolating host — service has active customer transactions." },
    ],
    iocs: [
      { type: "IP", value: "194.59.305.12", verdict: "malicious" },
      { type: "JA3 Hash", value: "51c64c77e60f...", verdict: "suspicious" },
    ],
  },
  {
    id: "INC-2110",
    title: "Compromised identity used for impossible travel + OAuth grant",
    severity: "high",
    status: "investigating",
    category: "Identity Compromise",
    assigneeId: "a2",
    createdAt: "2026-06-18T04:48:00Z",
    updatedAt: "2026-06-18T06:50:00Z",
    slaHoursRemaining: 5,
    affectedAssets: ["okta-tenant", "m365-tenant"],
    relatedAlertIds: ["ALT-30166", "ALT-30185"],
    summary:
      "A user account authenticated from two geographically distant locations within four minutes, followed by a suspicious OAuth application grant requesting mail read/send scope — a common precursor to business email compromise.",
    mitreTactics: ["Initial Access", "Persistence"],
    tags: ["bec", "identity", "oauth"],
    timeline: [
      { time: "2026-06-18T04:48:00Z", actor: "Okta", action: "Detection", detail: "Impossible travel flagged for user j.delgado@corp.example." },
      { time: "2026-06-18T05:10:00Z", actor: "Marcus Webb", action: "Triage", detail: "Forced session revocation and password reset for affected account." },
      { time: "2026-06-18T06:40:00Z", actor: "M365 Defender", action: "Detection", detail: "New OAuth grant detected with Mail.ReadWrite and Mail.Send scopes." },
      { time: "2026-06-18T06:50:00Z", actor: "Marcus Webb", action: "Containment", detail: "Revoked OAuth app consent, reviewing mailbox rules for forwarding." },
    ],
    iocs: [
      { type: "IP", value: "91.243.88.10", verdict: "suspicious" },
      { type: "OAuth App ID", value: "a92f-...-44de", verdict: "malicious" },
    ],
  },
  {
    id: "INC-2107",
    title: "Web shell discovered on public-facing web server",
    severity: "critical",
    status: "contained",
    category: "Web Application Compromise",
    assigneeId: "a2",
    createdAt: "2026-06-17T20:44:00Z",
    updatedAt: "2026-06-18T01:20:00Z",
    slaHoursRemaining: 8,
    affectedAssets: ["web-srv-07"],
    relatedAlertIds: ["ALT-30088", "ALT-30121"],
    summary:
      "A web shell was written to the public web root of web-srv-07, likely via an unpatched file-upload vulnerability. Follow-on activity included an unusually large upload to a personal cloud storage account from an internal workstation, suggesting data staging.",
    mitreTactics: ["Persistence", "Exfiltration"],
    tags: ["webshell", "exfiltration"],
    timeline: [
      { time: "2026-06-17T20:44:00Z", actor: "EDR", action: "Detection", detail: "Web shell signature match in /public/uploads/cache_a1.php." },
      { time: "2026-06-17T21:02:00Z", actor: "Priya Nair", action: "Containment", detail: "Quarantined file, blocked source IP at edge firewall." },
      { time: "2026-06-18T00:58:00Z", actor: "DLP", action: "Detection", detail: "Large upload (2.3 GB) from ws-legal-019 to personal cloud storage." },
      { time: "2026-06-18T01:20:00Z", actor: "Priya Nair", action: "Note", detail: "Host isolated pending forensic image; legal notified per data-handling policy." },
    ],
    iocs: [
      { type: "File Path", value: "/public/uploads/cache_a1.php", verdict: "malicious" },
      { type: "IP", value: "10.0.2.41", verdict: "suspicious" },
    ],
  },
  {
    id: "INC-2102",
    title: "Macro malware execution on sales workstation",
    severity: "medium",
    status: "resolved",
    category: "Malware",
    assigneeId: "a4",
    createdAt: "2026-06-18T03:55:00Z",
    updatedAt: "2026-06-18T04:30:00Z",
    slaHoursRemaining: 0,
    affectedAssets: ["ws-sales-066"],
    relatedAlertIds: ["ALT-30159"],
    summary:
      "A user opened an attachment containing a malicious macro that spawned cmd.exe. EDR blocked the subsequent download attempt and the host was re-imaged as a precaution.",
    mitreTactics: ["Execution"],
    tags: ["phishing", "macro"],
    timeline: [
      { time: "2026-06-18T03:55:00Z", actor: "EDR", action: "Detection", detail: "winword.exe spawned cmd.exe with base64-encoded argument." },
      { time: "2026-06-18T04:05:00Z", actor: "Jonah Okafor", action: "Containment", detail: "Process tree killed, host isolated." },
      { time: "2026-06-18T04:30:00Z", actor: "Jonah Okafor", action: "Resolution", detail: "Host re-imaged, user re-trained on phishing recognition." },
    ],
    iocs: [{ type: "File Hash", value: "1a2b3c...90ff", verdict: "malicious" }],
  },
  {
    id: "INC-2098",
    title: "Reconnaissance scan against DMZ subnet",
    severity: "low",
    status: "closed",
    category: "Reconnaissance",
    assigneeId: "a5",
    createdAt: "2026-06-18T05:05:00Z",
    updatedAt: "2026-06-18T05:40:00Z",
    slaHoursRemaining: 0,
    affectedAssets: ["dmz-fw-01"],
    relatedAlertIds: ["ALT-30171"],
    summary: "Low-volume port scan from a known scanning-as-a-service provider. No follow-on exploitation observed; source blocked at the perimeter.",
    mitreTactics: ["Reconnaissance"],
    tags: ["scanning"],
    timeline: [
      { time: "2026-06-18T05:05:00Z", actor: "IDS", action: "Detection", detail: "SYN scan detected across 1,200 ports in 40 seconds." },
      { time: "2026-06-18T05:40:00Z", actor: "Rae Chen", action: "Resolution", detail: "Source IP added to perimeter block list." },
    ],
    iocs: [{ type: "IP", value: "45.155.205.18", verdict: "suspicious" }],
  },
];

// ---- Chart data ----

export const eventsTimeline = [
  { hour: "00:00", critical: 1, high: 2, medium: 3, low: 4 },
  { hour: "02:00", critical: 2, high: 1, medium: 2, low: 3 },
  { hour: "04:00", critical: 1, high: 3, medium: 2, low: 2 },
  { hour: "06:00", critical: 3, high: 4, medium: 3, low: 2 },
  { hour: "08:00", critical: 2, high: 3, medium: 4, low: 5 },
  { hour: "10:00", critical: 1, high: 2, medium: 5, low: 4 },
  { hour: "12:00", critical: 0, high: 2, medium: 3, low: 3 },
  { hour: "14:00", critical: 1, high: 1, medium: 2, low: 4 },
  { hour: "16:00", critical: 2, high: 3, medium: 3, low: 3 },
  { hour: "18:00", critical: 1, high: 2, medium: 2, low: 2 },
  { hour: "20:00", critical: 0, high: 1, medium: 3, low: 3 },
  { hour: "22:00", critical: 1, high: 2, medium: 2, low: 2 },
];

export const severityBreakdown = [
  { name: "Critical", value: alerts.filter((a) => a.severity === "critical").length, key: "critical" },
  { name: "High", value: alerts.filter((a) => a.severity === "high").length, key: "high" },
  { name: "Medium", value: alerts.filter((a) => a.severity === "medium").length, key: "medium" },
  { name: "Low", value: alerts.filter((a) => a.severity === "low").length, key: "low" },
];

export const topAttackTechniques = [
  { name: "T1110 Brute Force", count: 18 },
  { name: "T1059 PowerShell", count: 15 },
  { name: "T1071 App Layer C2", count: 12 },
  { name: "T1078 Valid Accounts", count: 11 },
  { name: "T1486 Data Encrypted", count: 7 },
  { name: "T1053 Scheduled Task", count: 6 },
];

export const kpis = {
  openIncidents: incidents.filter((i) => i.status !== "resolved" && i.status !== "closed").length,
  criticalAlerts24h: alerts.filter((a) => a.severity === "critical").length,
  meanTimeToRespondMin: 14,
  alertsTriagedToday: 162,
  alertsTriagedDelta: 8.4,
  mttrDeltaMin: -3.2,
};

// ---- AI Investigation mock transcript ----

export interface AiMessage {
  id: string;
  role: "analyst" | "ai";
  content: string;
  timestamp: string;
  evidence?: { label: string; href?: string }[];
}

export const aiInvestigation: AiMessage[] = [
  {
    id: "m1",
    role: "analyst",
    content: "Summarize what we know about INC-2114 and tell me if it's the same actor behind INC-2113.",
    timestamp: "2026-06-18T07:52:00Z",
  },
  {
    id: "m2",
    role: "ai",
    content:
      "INC-2114 (ransomware on file-srv-01) and INC-2113 (C2 beacon on fin-app-03) share an overlapping timeline but currently no direct infrastructure overlap. INC-2114's kill chain started with Defender being disabled on ws-eng-027, followed by encryption on file-srv-01 and lateral movement to dc-primary using token impersonation. INC-2113's beaconing host, fin-app-03, has not appeared in the lateral movement path so far. Confidence these are the same actor: 38% — moderate-low. Recommend pivoting on the C2 IP 194.59.305.12 against DNS logs for the last 7 days to check for contact from any host in the INC-2114 blast radius.",
    timestamp: "2026-06-18T07:52:08Z",
    evidence: [{ label: "INC-2114 timeline" }, { label: "INC-2113 timeline" }, { label: "Threat intel: 194.59.305.12" }],
  },
  {
    id: "m3",
    role: "analyst",
    content: "Run that DNS pivot and check if app-srv-12 ever resolved that domain or IP.",
    timestamp: "2026-06-18T07:53:40Z",
  },
  {
    id: "m4",
    role: "ai",
    content:
      "Pivoted DNS and netflow logs for the past 7 days. app-srv-12 made no direct connections to 194.59.305.12, but it did resolve update-cdn-sync.net once, 11 minutes before the token impersonation alert fired. That domain currently resolves to an IP in the same /24 as the confirmed C2 address. This raises the likelihood of shared infrastructure to 71% — recommend treating INC-2113 and INC-2114 as a single coordinated campaign and merging response coordination.",
    timestamp: "2026-06-18T07:54:12Z",
    evidence: [{ label: "DNS query log — app-srv-12" }, { label: "Passive DNS: update-cdn-sync.net" }],
  },
  {
    id: "m5",
    role: "analyst",
    content: "Good catch. What containment steps haven't we taken yet?",
    timestamp: "2026-06-18T07:55:02Z",
  },
  {
    id: "m6",
    role: "ai",
    content:
      "Outstanding actions based on current playbook coverage: (1) fin-app-03 has not yet been isolated — it remains on the production network. (2) Credential rotation for svc-backup-sync is disabled but not yet rotated. (3) update-cdn-sync.net is not yet blocked at the DNS firewall or proxy layer. (4) No forensic image has been taken of app-srv-12, where the impersonation alert originated. I'd prioritize blocking the domain and isolating fin-app-03 first, since both are reversible and low-impact to revert if this turns out to be a false positive.",
    timestamp: "2026-06-18T07:55:31Z",
    evidence: [{ label: "Playbook: Coordinated Intrusion Response v3" }],
  },
];

export const suggestedPrompts = [
  "What's the blast radius if we isolate dc-primary right now?",
  "Draft an executive summary of INC-2114 for the CISO update.",
  "Which alerts in the last 24h share the same source IP as INC-2113?",
  "Has this MITRE technique combination been seen before in our environment?",
];
