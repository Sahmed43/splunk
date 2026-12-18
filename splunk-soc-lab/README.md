# Splunk SOC Investigation Lab: Web Server Compromise (BOTS v1)

Investigation of a simulated attack on a company website using **Splunk Enterprise** and Splunk's public **Boss of the SOC (BOTS) v1** dataset. I worked the case the way a SOC analyst would: triaged IDS alerts, pivoted through network and host logs with SPL, built a timeline, mapped attacker behavior to **MITRE ATT&CK**, built a detection dashboard and alert, and wrote an incident report.

> All data comes from Splunk's public BOTS v1 dataset (CC0 license). No employer, government or military data is used anywhere in this repository.

## Scenario

The dataset's premise: the public website of a fictional company, Wayne Enterprises (`imreallynotbatman.com`), has been defaced. My task was to find out who did it, how they got in, what they did on the server, and how to stop it from happening again.

## Summary of findings

[FILL IN: 2–3 sentences written for a manager. Who attacked, how they got in, what they did, and the impact.]

## Skills demonstrated

| Area | What I did |
|---|---|
| SIEM / SPL | Searched and correlated data with `stats`, `timechart`, `rex`, `eval`, `regex` and `tstats` |
| Network traffic analysis | Analyzed HTTP and DNS traffic captured by Splunk Stream |
| IDS alert triage | Reviewed Suricata alerts and tied them to the traffic behind them |
| Host analysis | Traced process creation and network connections in Sysmon logs |
| Threat framework | Mapped each attacker action to MITRE ATT&CK |
| Detection engineering | Built a SOC dashboard and a password-guessing alert |
| Incident reporting | Wrote an incident report with a timeline, IOCs and recommendations |

## Environment

| Component | Details |
|---|---|
| SIEM | Splunk Enterprise [FILL IN: version], single instance on [FILL IN: Windows 11 / Ubuntu VM] |
| Dataset | BOTS v1, pre-indexed, `index=botsv1` (events from August 2016) |
| Data sources | Splunk Stream (HTTP, DNS), Suricata IDS, FortiGate firewall, IIS, Sysmon, Windows event logs |
| Framework | MITRE ATT&CK Enterprise |

## Investigation approach

1. **Inventory:** what data exists and over what time range
2. **Reconnaissance:** who scanned the website, with what tool, and what the IDS saw
3. **Initial access:** how the attacker got into the site's admin panel
4. **Actions on the server:** what files were uploaded and executed
5. **Impact:** how the site was defaced
6. **Infrastructure and IOCs:** attacker IPs, domains and file hashes

Every search is in [`searches/spl-queries.md`](searches/spl-queries.md), with what I was looking for and what I found.

## Key findings

| Phase | Finding | Evidence | ATT&CK |
|---|---|---|---|
| Reconnaissance | [FILL IN] | [FILL IN: sourcetype and search #] | [FILL IN] |
| Initial access | [FILL IN] | [FILL IN] | [FILL IN] |
| Actions on the server | [FILL IN] | [FILL IN] | [FILL IN] |
| Impact | [FILL IN] | [FILL IN] | [FILL IN] |

Full details are in the [incident report](incident-report.md).

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| IP address | [FILL IN] | [FILL IN] |
| IP address | [FILL IN] | [FILL IN] |
| Domain | [FILL IN] | [FILL IN] |
| File name and MD5 | [FILL IN] | [FILL IN] |

## Dashboard

![SOC dashboard](screenshots/dashboard.png)

Dashboard source: [`dashboards/soc-dashboard.xml`](dashboards/soc-dashboard.xml)

## Detection

I wrote an alert that flags password guessing against a web login page: [`detections/brute-force-alert.md`](detections/brute-force-alert.md). Run against the BOTS v1 data, it [FILL IN: what it caught, and how early in the attack].

## Lessons learned

- [FILL IN: one thing you learned about the investigation process]
- [FILL IN: one thing you would detect earlier next time]
- [FILL IN: one Splunk technique you will keep using]

## Repository contents

```
splunk-soc-lab/
├── README.md                    Project overview (this page)
├── incident-report.md           Full incident report
├── docs/
│   └── lab-setup.md             How to rebuild this lab
├── searches/
│   └── spl-queries.md           Every search, what it showed, ATT&CK mapping
├── dashboards/
│   └── soc-dashboard.xml        Splunk dashboard (Classic / Simple XML)
├── detections/
│   └── brute-force-alert.md     Alert logic, settings and testing
└── screenshots/                 Evidence screenshots
```

## Reproduce this lab

See [`docs/lab-setup.md`](docs/lab-setup.md).

## Next steps

- BOTS v1 scenario 2: ransomware on a Windows desktop
- BOTS v2 and v3 datasets

## Author

**Syed E. Ahmed** · CompTIA CySA+ · CompTIA Security+ · [LinkedIn](https://www.linkedin.com/in/syed-e-ahmed-95941aa1)
