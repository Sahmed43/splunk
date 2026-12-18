# Incident Report: Defacement of imreallynotbatman.com

| Field | Value |
|---|---|
| Report ID | IR-BOTSV1-001 |
| Analyst | Syed E. Ahmed |
| Report date | [FILL IN] |
| Incident date | [FILL IN: from your timeline] |
| Status | Closed (lab exercise) |
| Severity | [FILL IN: Low / Medium / High / Critical] because [FILL IN: one-line reason] |
| Data | Splunk BOTS v1 dataset (simulated incident) |

## 1. Executive summary

[FILL IN: 3–4 sentences for leadership, with no jargon. What happened, how the attacker got in, what the impact was, and the most important fix.]

## 2. Scope

- **Systems involved:** [FILL IN: web server host name and IP]
- **Time window analyzed:** [FILL IN]
- **Data sources used:** Splunk Stream HTTP and DNS, Suricata IDS, Sysmon, [FILL IN: any others you used]

## 3. Timeline

Times shown in [FILL IN: the time zone your Splunk displays]. Delete any row your evidence does not support, and add rows for anything else you find.

| Time | Event | Data source | Search |
|---|---|---|---|
| [FILL IN] | Scanning of the website begins from [FILL IN] | stream:http, suricata | 1.1, 1.3 |
| [FILL IN] | Password guessing against the admin login begins from [FILL IN] | stream:http | 2.1, 2.3 |
| [FILL IN] | Successful admin login from [FILL IN] | stream:http | 2.4 |
| [FILL IN] | File [FILL IN] uploaded to the server | stream:http | 3.1 |
| [FILL IN] | File executed on [FILL IN] | Sysmon | 3.2 |
| [FILL IN] | Website defaced | stream:http, suricata | 4.1, 4.2 |

## 4. Analysis

### 4.1 Reconnaissance

**What happened:** [FILL IN]

**Evidence:** [FILL IN: key results, with search numbers from `searches/spl-queries.md`]

![Scanner activity in Suricata](screenshots/recon-suricata.png)

### 4.2 Initial access

**What happened:** [FILL IN]

**Evidence:** [FILL IN]

![Password guessing attempts](screenshots/bruteforce-attempts.png)

### 4.3 Actions on the server

**What happened:** [FILL IN]

**Evidence:** [FILL IN]

![Uploaded file executed (Sysmon)](screenshots/sysmon-execution.png)

### 4.4 Impact

**What happened:** [FILL IN]

**Evidence:** [FILL IN]

![Defacement traffic](screenshots/defacement.png)

## 5. MITRE ATT&CK mapping

These are the techniques to check. Keep only the rows your evidence supports, and add any others you find.

| Tactic | Technique | ID | Evidence | Confirmed |
|---|---|---|---|---|
| Reconnaissance | Active Scanning: Vulnerability Scanning | T1595.002 | [FILL IN] | [Yes/No] |
| Credential Access | Brute Force: Password Guessing | T1110.001 | [FILL IN] | [Yes/No] |
| Initial Access | Valid Accounts | T1078 | [FILL IN] | [Yes/No] |
| Command and Control | Ingress Tool Transfer | T1105 | [FILL IN] | [Yes/No] |
| Persistence | Server Software Component: Web Shell | T1505.003 | [FILL IN] | [Yes/No] |
| Execution | Command and Scripting Interpreter | T1059 | [FILL IN] | [Yes/No] |
| Impact | Defacement: External Defacement | T1491.002 | [FILL IN] | [Yes/No] |

## 6. Indicators of compromise

| Type | Value | First seen | Context |
|---|---|---|---|
| IP address | [FILL IN] | [FILL IN] | [FILL IN] |
| IP address | [FILL IN] | [FILL IN] | [FILL IN] |
| Domain | [FILL IN] | [FILL IN] | [FILL IN] |
| File name | [FILL IN] | [FILL IN] | [FILL IN] |
| MD5 | [FILL IN] | [FILL IN] | [FILL IN] |

## 7. Impact assessment

- **Confidentiality:** [FILL IN: was any data accessed or taken?]
- **Integrity:** [FILL IN: what was changed?]
- **Availability:** [FILL IN: was anything taken offline?]

## 8. Recommendations

### Containment

- [FILL IN]

### Eradication and recovery

- [FILL IN]

### Prevention

- [FILL IN]

*Consider: who can reach the admin page, account lockout and MFA, what file types the site accepts, and patching what the scanner targeted.*

### Detection

- Deploy the password-guessing alert in [`detections/brute-force-alert.md`](detections/brute-force-alert.md).
- [FILL IN: one more detection that would have caught this attack earlier]

## 9. Lessons learned

[FILL IN: what went well in the investigation, what was hard, and what you would do differently.]
