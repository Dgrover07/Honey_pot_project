<div align="center">

# 🛡️ T-POT v24.04 SOC THREAT INTELLIGENCE PIPELINE
### *Enterprise Multi-Honeypot Sensor Topology & Security Engineering Framework*

[![T-Pot Framework](https://img.shields.io/badge/T--Pot-v24.04-00f2fe?style=for-the-badge&logo=docker&logoColor=white)](https://github.com/telekom-security/tpot-autoinstall)
[![Suricata NIDS](https://img.shields.io/badge/NIDS-Suricata--7.0-ef4444?style=for-the-badge&logo=suricata&logoColor=white)](https://suricata.io/)
[![Elastic Stack](https://img.shields.io/badge/SIEM-Elasticsearch%20%7C%20Kibana-10b981?style=for-the-badge&logo=elastic&logoColor=white)](https://www.elastic.co/)
[![SOC Lifecycle](https://img.shields.io/badge/Framework-6--Phase%20SOC%20Lifecycle-8b5cf6?style=for-the-badge&logo=matrix&logoColor=white)](#-the-6-phase-soc-lifecycle)
[![License](https://img.shields.io/badge/License-MIT-3b82f6?style=for-the-badge)](LICENSE)

<p align="center">
  <b>An end-to-end Security Operations Center (SOC) threat intelligence and security engineering project analyzing real-world attack telemetry captured via an enterprise multi-honeypot deployment (<code>T-Pot v24.04</code>) and Suricata Network Intrusion Detection System (NIDS).</b>
</p>

[📊 Executive Summary](#-executive-threat-summary) •
[🏗️ Architecture](#️-01-deployment-infrastructure--architecture) •
[🚨 Detection Rules](#-03-detection-siem-rules--nids-signatures) •
[🔍 Threat Analysis](#-04-analysis-forensic-deep-dive) •
[🛡️ Defensive Playbook](#️-06-defensive-recommendations-hardening--mitigation) •
[💻 Live Dashboard](#-interactive-soc-executive-dashboard)

---

</div>

## 🎯 The 6-Phase SOC Lifecycle

This repository converts raw, un-curated honeypot telemetry into a production-grade SOC Threat Intelligence and Security Engineering framework:

```mermaid
graph LR
    A["🏗️ 01. DEPLOYMENT<br/><b>T-Pot & Suricata</b>"] --> B["📥 02. COLLECTION<br/><b>ELK & ECS Engine</b>"]
    B --> C["🚨 03. DETECTION<br/><b>Suricata, Sigma & KQL</b>"]
    C --> D["🔍 04. ANALYSIS<br/><b>Forensic Deep Dive</b>"]
    D --> E["📋 05. FINDINGS<br/><b>IOCs & MITRE ATT&CK</b>"]
    E --> F["🛡️ 06. DEFENSIVE REC.<br/><b>Hardening & SOAR</b>"]

    style A fill:#0b0f19,stroke:#00f2fe,stroke-width:2px,color:#fff
    style B fill:#0b0f19,stroke:#3b82f6,stroke-width:2px,color:#fff
    style C fill:#0b0f19,stroke:#8b5cf6,stroke-width:2px,color:#fff
    style D fill:#0b0f19,stroke:#ec4899,stroke-width:2px,color:#fff
    style E fill:#0b0f19,stroke:#f59e0b,stroke-width:2px,color:#fff
    style F fill:#0b0f19,stroke:#10b981,stroke-width:2px,color:#fff
```

---

## 📊 Executive Threat Summary

> [!IMPORTANT]
> **Key Finding**: Threat telemetry captured during the assessment window revealed high-volume automated exploit probing targeting exposed legacy remote management services (`SMB`, `Telnet`, `RDP`, `SSH`). Over **84.7%** of recorded NIDS alerts corresponded to NSA Shadow Brokers kernel backdoor communication (`DoublePulsar`).

| Threat Metric | Metric Value | Primary SOC Threat Context | Severity |
| :--- | :---: | :--- | :---: |
| **Total Honeypot Hits** | **141 Events** | Telemetry captured across 6 active honeypot daemons | `INFO` |
| **Total NIDS Alerts** | **1,889+ Alerts** | Real-time promiscuous packet payload inspection via Suricata | <span style="color:#ef4444;font-weight:bold;">HIGH</span> |
| **Top Target Port** | **Port 23 / Telnet** | 33 attacks (23.4% of total honeypot hit volume) | <span style="color:#f59e0b;font-weight:bold;">MEDIUM</span> |
| **Critical Alert Signature** | **SID 2024766** | `ET EXPLOIT DoublePulsar Backdoor installation` (1,601 alerts) | <span style="color:#ef4444;font-weight:bold;">CRITICAL</span> |
| **Top Exploited CVE** | **CVE-2012-0152** | `MS12-020` Remote Desktop Protocol (RDP) Denial of Service | <span style="color:#ef4444;font-weight:bold;">HIGH</span> |
| **Top Attacker ASN** | **AS5089 (Virgin Media)** | 18 honeypot attacks (Top threat source IP: `80.195.138.223`) | <span style="color:#f59e0b;font-weight:bold;">MEDIUM</span> |

---

## 🏗️ 01. DEPLOYMENT (Infrastructure & Architecture)

> [!NOTE]
> The threat sensor cluster is provisioned on an isolated Cloud Virtual Machine (Ubuntu 22.04 LTS) running **T-Pot Multi-Honeypot v24.04**. All daemons execute within isolated Docker containers on a internal bridge network, tapped inline by Suricata NIDS.

### 🌐 System Network Architecture & Container Topology

```mermaid
flowchart TD
    subgraph Internet ["🌐 External Internet / Threat Actors"]
        Attacker["🥷 Threat Actors / Automated Scanners / Botnets"]
    end

    subgraph CloudHost ["💻 Cloud Host VM (Ubuntu 22.04 LTS)"]
        Firewall["🛡️ Edge Firewall & Gateway"]
        TAP["👁️ Suricata NIDS (Promiscuous Packet Tap)"]
        
        subgraph DockerCluster ["🐳 T-Pot v24.04 Containerized Honeypots"]
            Cowrie["🐝 <b>Cowrie</b><br/><i>SSH & Telnet (22, 23)</i>"]
            Dionaea["🐝 <b>Dionaea</b><br/><i>SMB Malware (445)</i>"]
            RDPHP["🐝 <b>RDPHoneypot</b><br/><i>RDP Service (3389)</i>"]
            Tanner["🐝 <b>Tanner</b><br/><i>Web Application (80, 443)</i>"]
            Ciscoasa["🐝 <b>Ciscoasa</b><br/><i>Cisco ASA VPN (500)</i>"]
            Honeytrap["🐝 <b>H0neytr4p</b><br/><i>Dynamic Port Listener</i>"]
        end
    end

    Attacker -->|Inbound Attack Packets| Firewall
    Firewall -->|Port Mirror| TAP
    Firewall -->|Routed Traffic| DockerCluster
```

### 🐝 Deployed Honeypot Sensor Details

- 🟢 **Cowrie (`Ports 22, 23`)**: Medium-interaction SSH/Telnet honeypot capturing credentials, command history, and file drops.
- 🔴 **Dionaea (`Port 445`)**: Low/Medium-interaction honeypot trapping SMB exploit payloads (`MS17-010 / EternalBlue`).
- 🟡 **RDPHoneypot (`Port 3389`)**: Emulates Windows RDP endpoints to capture brute-force sessions and RDP DoS exploits.
- 🔵 **Tanner & H0neytr4p (`Ports 80, 443`)**: Web application honeypots evaluating automated vulnerability scanners.
- 🟣 **Ciscoasa (`Port 500`)**: Emulates Cisco ASA firewall interfaces for VPN exploit probing.
- ⚡ **Suricata NIDS**: Sniffs promiscuous host network interfaces in real time against Emerging Threats (ET) rule sets.

---

## 📥 02. COLLECTION (SIEM Data Pipeline)

> [!TIP]
> All raw honeypot events and Suricata `eve.json` log streams are ingested, enriched, and normalized via an **Elastic Stack (Filebeat → Logstash → Elasticsearch → Kibana)** data pipeline.

```mermaid
graph LR
    HoneypotLogs["📄 Honeypot JSON Logs"] --> Filebeat["📦 Filebeat Agent"]
    SuricataLogs["⚡ Suricata eve.json"] --> Filebeat
    Filebeat --> Logstash["⚙️ Logstash Pipeline<br/><i>(GeoIP & ECS Normalization)</i>"]
    Logstash --> ES[("💾 Elasticsearch Cluster<br/><i>(Daily Index Rotation)</i>")]
    ES --> Kibana["🖥️ Kibana SOC Dashboards"]

    style HoneypotLogs fill:#121a2b,stroke:#00f2fe,color:#fff
    style SuricataLogs fill:#121a2b,stroke:#ef4444,color:#fff
    style Filebeat fill:#121a2b,stroke:#3b82f6,color:#fff
    style Logstash fill:#121a2b,stroke:#8b5cf6,color:#fff
    style ES fill:#121a2b,stroke:#10b981,color:#fff
    style Kibana fill:#121a2b,stroke:#f59e0b,color:#fff
```

### 🔄 Data Processing & ECS Field Mapping
- **Elastic Common Schema (ECS)**: Standardizes data fields (`source.ip`, `destination.port`, `suricata.signature`, `event.dataset`).
- **GeoIP & ASN Enrichment**: Logstash pipelines query MaxMind GeoLite2 databases to enrich every incoming IP event with Autonomous System Numbers (ASN), organization names, and geographic country codes.
- **Storage Retention**: Daily indices (`tpot-suricata-YYYY.MM.DD`, `tpot-cowrie-YYYY.MM.DD`) with a 30-day hot/warm lifecycle retention policy.

---

## 🚨 03. DETECTION (SIEM Rules & NIDS Signatures)

> [!WARNING]
> Detection rules are engineered to catch reconnaissance scanning, exploit delivery, and protocol denial-of-service attempts in real time across NIDS, SIEM, and Threat Hunting platforms.

### 1. Custom Suricata NIDS Rules ([`rules/suricata_custom.rules`](file:///e:/Work/Honey_pot_VM_SF/rules/suricata_custom.rules))

```suricata
# ==============================================================================
# Rule 1: DoublePulsar SMB Kernel Backdoor Communication (1,601 Hits)
# ==============================================================================
alert smb $EXTERNAL_NET any -> $HOME_NET 445 (
    msg:"SOC-RULE - DoublePulsar SMB Backdoor Ping/Session Setup Attempt";
    flow:to_server,established;
    content:"|ff|SMB"; offset:4; depth:4;
    content:"|0e 00 00 00|"; distance:0;
    reference:cve,2017-0144;
    classtype:trojan-activity;
    sid:9000001; rev:1;
)

# ==============================================================================
# Rule 2: Nmap SYN Stealth Scan Detection (WinSize 1024) (20 Hits)
# ==============================================================================
alert tcp $EXTERNAL_NET any -> $HOME_NET any (
    msg:"SOC-RULE - Nmap SYN Stealth Scan Detected (WinSize 1024)";
    flags:S; window:1024;
    threshold:type threshold, track by_src, count 5, seconds 10;
    reference:url,nmap.org;
    classtype:attempted-recon;
    sid:9000002; rev:1;
)

# ==============================================================================
# Rule 3: Microsoft RDP SYN-Reset DoS Attempt (CVE-2012-0152) (5 Hits)
# ==============================================================================
alert tcp $EXTERNAL_NET any -> $HOME_NET 3389 (
    msg:"SOC-RULE - RDP Syn-Reset Denial of Service Attempt (CVE-2012-0152)";
    flags:S;
    threshold:type limit, track by_src, count 1, seconds 30;
    reference:cve,2012-0152;
    classtype:attempted-dos;
    sid:9000003; rev:1;
)
```

### 2. Portable Sigma Detection Rules ([`rules/sigma_rules.yml`](file:///e:/Work/Honey_pot_VM_SF/rules/sigma_rules.yml))
Includes production Sigma definitions for **DoublePulsar SMB Probing**, **RDP CVE-2012-0152 DoS**, and **SSH/Telnet Password Spraying** ready for compilation to Splunk SPL, Elastic KQL, or Microsoft Sentinel KQL.

### 3. Elastic KQL Triage Queries ([`rules/elastic_soc_queries.kql`](file:///e:/Work/Honey_pot_VM_SF/rules/elastic_soc_queries.kql))
```kql
# Triage DoublePulsar Backdoor Communications
alert.signature.id: 2024766 OR alert.signature: "*DoublePulsar*"

# Filter Top Threat Source IPs Identified in Honeypot Assessment
source.ip: ("80.195.138.223" OR "185.241.208.245" OR "187.132.237.112" OR "193.140.142.9")
```

---

## 🔍 04. ANALYSIS (Forensic Deep Dive)

Forensic examination of captured payloads revealed 6 primary threat vectors:

<details open>
<summary><b>⚡ Expand Vector A: DoublePulsar NSA SMB Kernel Backdoor (1,601 Alerts)</b></summary>
<br>

- **Target Port**: `TCP/445 (SMB)`
- **Suricata SID**: `2024766` (`ET EXPLOIT [PTsecurity] DoublePulsar Backdoor installation communication`)
- **Forensic Findings**: Suricata logged **1,601 alerts** targeting port 445. DoublePulsar is a ring-0 kernel payload leaked by Shadow Brokers (associated with `MS17-010 / EternalBlue`). Adversaries executed automated ping probes against port 445 seeking hosts previously compromised by ring-0 backdoors to inject malicious DLL payloads.
</details>

<details>
<summary><b>⚡ Expand Vector B: Telnet IoT Botnet Reconnaissance Sweep (33 Attacks / Port 23)</b></summary>
<br>

- **Target Port**: `TCP/23 (Telnet)`
- **Honeypot Sensor**: `Cowrie`
- **Forensic Findings**: Port 23 received 33 attacks (23.4% of total honeypot hit volume). Captured telemetry exhibited automated Mirai and Qbot botnet signatures executing high-frequency login sweeps testing weak default credentials (`admin/admin`, `root/12345`).
</details>

<details>
<summary><b>⚡ Expand Vector C: SSH Dictionary Brute-Force & Credential Spraying (13 Attacks / Port 22)</b></summary>
<br>

- **Target Port**: `TCP/22 (SSH)`
- **Honeypot Sensor**: `Cowrie`
- **Forensic Findings**: Cowrie logged 13 distinct SSH credential brute-force sessions (6 at 12:00 UTC, 7 at 15:00 UTC). Attackers utilized automated dictionary lists attempting to secure interactive shell access.
</details>

<details>
<summary><b>⚡ Expand Vector D: RDP Denial of Service Attempt (CVE-2012-0152 / MS12-020)</b></summary>
<br>

- **Target Port**: `TCP/3389 (RDP)`
- **Suricata SID**: `2014384` (`ET DOS Microsoft Remote Desktop Syn then Reset 30 Second DoS Attempt`)
- **Forensic Findings**: Suricata flagged 5 alerts mapped to **CVE-2012-0152**. Threat actors transmitted malformed TCP SYN-RST packet bursts designed to trigger a protocol stack corruption and crash Windows Remote Desktop services.
</details>

<details>
<summary><b>⚡ Expand Vector E: Web Application Vulnerability Probing (20 Attacks / Ports 80, 443)</b></summary>
<br>

- **Target Ports**: `TCP/80 (HTTP)`, `TCP/443 (HTTPS)`
- **Honeypot Sensors**: `Tanner`, `H0neytr4p`
- **Forensic Findings**: 14 attacks targeted HTTPS and 6 targeted HTTP. Telemetry showed automated web crawlers seeking exposed phpMyAdmin instances, unpatched CMS endpoints, and open directory listings.
</details>

<details>
<summary><b>⚡ Expand Vector F: Nmap SYN Stealth Reconnaissance Scanning (20 Alerts)</b></summary>
<br>

- **Suricata SID**: `2009582` (`ET SCAN NMAP -sS window 1024`)
- **Forensic Findings**: Suricata caught 20 instances of Nmap stealth SYN port scans with fixed TCP window size `1024` conducting pre-exploitation mapping across perimeter ports.
</details>

### 🌐 Threat Actor Autonomous System (ASN) Attribution

```
Top Attacker Autonomous Systems (ASNs):
├── AS5089  Virgin Media (United Kingdom) ─────────────── 18 Attacks (Top IP: 80.195.138.223)
├── AS4134  Chinanet (China) ──────────────────────────── 10 Attacks
├── AS210558 1337 Services GmbH (Germany/Seychelles) ──── 9 Attacks  (Top IP: 185.241.208.245)
├── AS8151  UNINET (Mexico) ───────────────────────────── 8 Attacks  (Top IP: 187.132.237.112)
├── AS8517  National Academic Net (Turkey) ────────────── 6 Attacks  (Top IP: 193.140.142.9)
└── AS9121  Turk Telekom (Turkey) ─────────────────────── 6 Attacks  (Top IP: 81.214.142.193)
```

---

## 📋 05. FINDINGS (IOC Inventory & Threat Landscape)

### 📌 High-Confidence Indicators of Compromise (IOC Inventory)

| Category | Indicator Value | Context / Attribution | Observed Events | Risk Severity |
| :--- | :--- | :--- | :---: | :---: |
| **Source IP** | `80.195.138.223` | AS5089 Virgin Media (United Kingdom) | 18 Hits | <span style="color:#ef4444;font-weight:bold;">HIGH</span> |
| **Source IP** | `185.241.208.245` | AS210558 1337 Services GmbH (Germany) | 8 Hits | <span style="color:#ef4444;font-weight:bold;">HIGH</span> |
| **Source IP** | `187.132.237.112` | AS8151 UNINET (Mexico) | 8 Hits | <span style="color:#ef4444;font-weight:bold;">HIGH</span> |
| **Source IP** | `193.140.142.9` | AS8517 Academic Network (Turkey) | 6 Hits | <span style="color:#f59e0b;font-weight:bold;">MEDIUM</span> |
| **Source IP** | `81.214.142.193` | AS9121 Turk Telekom (Turkey) | 6 Hits | <span style="color:#f59e0b;font-weight:bold;">MEDIUM</span> |
| **Suricata SID** | `2024766` | DoublePulsar SMB Backdoor Installation Communication | 1,601 Alerts | <span style="color:#ef4444;font-weight:bold;">CRITICAL</span> |
| **Suricata SID** | `2009582` | Nmap SYN Stealth Scan (WinSize 1024) | 20 Alerts | <span style="color:#f59e0b;font-weight:bold;">MEDIUM</span> |
| **Suricata SID** | `2014384` | RDP Syn-Reset DoS Attempt | 5 Alerts | <span style="color:#ef4444;font-weight:bold;">HIGH</span> |
| **CVE ID** | `CVE-2012-0152` | MS12-020 Microsoft RDP Remote Code Execution / DoS | 5 Hits | <span style="color:#ef4444;font-weight:bold;">HIGH</span> |

### 🗺️ MITRE ATT&CK Matrix Mapping

| ATT&CK Tactic | Technique ID | Technique Name | Observed Event Evidence |
| :--- | :--- | :--- | :--- |
| **Reconnaissance** | `T1595.001` | Active Scanning: Port Scans | Nmap SYN stealth scans targeting ports 22, 23, 80, 443, 445, 3389 |
| **Credential Access** | `T1110.001` | Brute Force: Password Guessing | Automated dictionary spraying against Cowrie SSH & Telnet daemons |
| **Initial Access** | `T1210` | Exploitation of Remote Services | DoublePulsar SMB backdoor probing & MS17-010 exploit sweeps |
| **Impact** | `T1499.002` | Endpoint DoS: OS Exhaustion | Malformed RDP SYN-RST payload execution (CVE-2012-0152) |

---

## 🛡️ 06. DEFENSIVE RECOMMENDATIONS (Hardening & Mitigation)

> [!CAUTION]
> **Actionable SOC Remediation Playbook**: Implement the following perimeter and host security controls immediately to neutralize identified attack vectors:

### 🧱 1. Perimeter & Network Firewall Controls
- **Block High-Risk Ports at Edge Firewall**: Drop inbound traffic on **Port 445 (SMB)** and **Port 23 (Telnet)** completely at the cloud security group / edge firewall level. SMB must never be exposed publicly.
- **RDP Network Isolation**: Restrict TCP/3389 (RDP) behind a Zero-Trust Network Access (ZTNA) gateway or SSL VPN with Network Level Authentication (NLA) and Multi-Factor Authentication (MFA) enforced.

### 🔐 2. Protocol & Endpoint Hardening
- **Disable SMBv1 Protocol**: Enforce SMBv2/v3 with SMB signing across all endpoints to eliminate MS17-010 and DoublePulsar exploit vectors.
- **SSH Hardening**: Set `PasswordAuthentication no` in `/etc/ssh/sshd_config`, enforce Ed25519 public keys, and deploy Fail2ban with a 5-try ban threshold.

### 🤖 3. Automated IP Banning (Fail2ban / IPTables Script)
```bash
#!/bin/bash
# ==============================================================================
# SOC Automated Incident Response: Block Top Threat Offender IPs
# ==============================================================================
THREAT_IPS=("80.195.138.223" "185.241.208.245" "187.132.237.112" "193.140.142.9" "81.214.142.193")

for IP in "${THREAT_IPS[@]}"; do
    echo "[+] Dropping inbound traffic from Threat IP: $IP"
    sudo ufw deny from "$IP" to any comment "SOC Threat Intel Block"
done
sudo ufw reload
```

### 🩹 4. Security Patching Schedule
- Prioritize applying Microsoft Security Bulletins **MS12-020** (`CVE-2012-0152`) and **MS17-010** (`CVE-2017-0144`).

---

## 💻 Interactive SOC Executive Dashboard

An interactive, dark-mode web application is provided in the [`dashboard/`](file:///e:/Work/Honey_pot_VM_SF/dashboard/index.html) directory featuring Chart.js visualizations, live IOC search filters, and dynamic SOC lifecycle navigation:

```bash
# Serve interactive web dashboard using Python HTTP server
python -m http.server 8000 --directory dashboard
```

> Open `http://localhost:8000` in your web browser to interactively explore charts, filter threat IOCs, and navigate the 6-phase SOC lifecycle.

---

## 📁 Repository Directory Structure

```
Honey_pot_VM_SF/
├── README.md                           # Master SOC Portfolio Documentation & Threat Report
├── iocs.json                           # Extracted IOC Threat Intelligence Data (JSON)
├── rules/                              # Threat Detection Rules Suite
│   ├── suricata_custom.rules           # Custom Suricata NIDS Signatures
│   ├── sigma_rules.yml                 # Standardized SIEM Detection Rules (Sigma)
│   └── elastic_soc_queries.kql         # Kibana Query Language (KQL) Queries
├── scripts/                            # SOC Data Analytics Engine
│   ├── soc_analytics.py                # Python Log Parser & Metrics Calculator
│   └── soc_analytics.ps1               # PowerShell Analytics Script
├── dashboard/                          # Interactive SOC Web Dashboard
│   ├── index.html                      # Glassmorphism HTML5 Dashboard
│   ├── styles.css                      # Dark-Mode Styling & Layouts
│   └── app.js                          # Chart.js Visualizations & Logic
└── [CSV Log Exports & Screenshots]    # Raw T-Pot Honeypot Telemetry & Artifacts
```

---

<div align="center">
  <sub>Created for SOC Analyst & Security Engineering Portfolio Assessment.</sub>
</div>
