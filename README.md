# Intrusion Detection for Codeline IT Training Company

Middle East College – Diploma Project 1 (Cybersecurity) · Supervisor: Mir Suleman
Team: Ahmed Al Mukhaini, Al Faisal Al-Hinai, Omar Al Maamari, Aysha Al Qalhati

A GNS3 lab that protects a training company's network with **pfSense CE 2.7.2** (zone firewall, VLANs,
OpenVPN) and **Suricata** (IDS on four zones, IPS-style blocking on WAN and DMZ).

## Topology

| Zone | Interface | Subnet | Nodes |
|---|---|---|---|
| WAN | em0 | DHCP (192.168.42.0/24 in the lab) | KALI-EXT (external attacker / remote staff) |
| MGMT (LAN) | em1 | 10.10.99.0/24 | ADMIN-PC 10.10.99.10 |
| DMZ | em2 | 172.16.10.0/24 | PUB-WEB .10, AUTO-SRV .20 (nginx, HTTPS) |
| SERVERS | em1.10 | 10.10.10.0/24 | INT-WEB .20 (staff portal, Adminer :8080) |
| DATA | em1.15 | 10.10.15.0/24 | DB-SRV .10 (MariaDB 11, fake trainee/IBAN data) |
| STAFF | em1.20 | 10.10.20.0/24 | STAFF-PC (DHCP) |
| TRAINEES | em1.30 | 10.10.30.0/24 | TRAINEE-PC, KALI-INT (insider) |
| GUESTS | em1.40 | 10.10.40.0/24 | GUEST-PC |
| VPN | tun | 10.10.50.0/24 | OpenVPN remote staff (`staff.remote`) |

All internal zones meet SW-CORE (802.1Q trunk to pfSense em1).

## Repository contents

| Path | What |
|---|---|
| `pfsense/s5_firewall_rules.php` | Stage 5: aliases + zone firewall rules (run on pfSense with `php`) |
| `pfsense/s7_openvpn_rules.php` | Stage 7: OpenVPN tunnel rules (DMZ web + portal only, database always blocked) |
| `suricata/codeline.rules` | 7 custom Suricata rules, SIDs 9000001–9000007 |
| `suricata/s6_load_custom_rules.php` | Stage 6: loads `codeline.rules` into every Suricata interface |
| `tests/test-cases.xlsx` | Test plan and results: T01–T09, attack scenarios A1–A10, detection rate |
| `tools/sanitize_config.py` | Strips passwords and keys from a pfSense `config.xml` backup |

## Suricata configuration

- Interfaces: WAN, DMZ, TRAINEES, GUESTS · Home Net: `CODELINE_HOME` (10.10.0.0/16, 172.16.10.0/24, WAN IP)
- Rule sets: ET Open (scan, exploit, sql, web_server, web_specific_apps, attack_response, dos),
  Snort GPLv2 Community, Feodo Tracker, plus `custom.rules`
- Blocking: Legacy mode on WAN and DMZ, block source IP, kill states, default pass list
  (protects the firewall, its gateway/DNS and all internal networks)

## Custom rules (SIDs)

| SID | Detects |
|---|---|
| 9000001 | SSH brute-force attempt |
| 9000002 | Trainee or guest probing the database |
| 9000003 | Possible IBAN data exfiltration (Omani IBAN pattern) |
| 9000004 | Compromised DMZ host contacting the internal network |
| 9000005 | Possible SYN flood |
| 9000006 | Possible port scan |
| 9000007 | Trainee or guest probing the firewall GUI |

## Results

See `tests/test-cases.xlsx`. Functional tests T01–T08 passed on 11-Dec-2026.

## Safety

All testing was done only against the lab's own nodes inside GNS3. No real systems, college network or
internet hosts were targeted. All personal and banking data in the lab is fictitious.
