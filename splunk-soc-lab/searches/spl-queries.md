# SPL searches

Every search I ran during the investigation, in the order I ran them, with what I was looking for and what I found.

**Before you start:** set the time picker to **All time**. The events are from August 2016.

## Investigation notebook

Values in angle brackets, like `<WEB_SERVER_IP>`, are things I discovered along the way and then reused in later searches.

| Placeholder | What it is | Found in | Value |
|---|---|---|---|
| `<WEB_SERVER_IP>` | IP address of imreallynotbatman.com | 1.1 | [FILL IN] |
| `<SCANNER_IP>` | Source that scanned the website | 1.1, 1.2 | [FILL IN] |
| `<BRUTE_FORCE_IP>` | Source that guessed passwords | 2.1, 2.3 | [FILL IN] |
| `<UPLOADED_FILE>` | Suspicious file uploaded to the server | 3.1 | [FILL IN] |
| `<WEB_SERVER_HOSTNAME>` | Host name of the web server | 3.2 | [FILL IN] |
| `<ATTACKER_DOMAIN>` | Domain the attacker used | 4.1, 4.2 | [FILL IN] |

---

## 0. Inventory

### 0.1 What data sources exist?

```spl
| tstats count where index=botsv1 by sourcetype
| sort - count
```

**Looking for:** the sourcetypes available, so I know where to search.
**Finding:** [FILL IN]

### 0.2 What time range does the data cover?

```spl
| tstats min(_time) AS first_event max(_time) AS last_event where index=botsv1
| eval first_event=strftime(first_event, "%Y-%m-%d %H:%M:%S"), last_event=strftime(last_event, "%Y-%m-%d %H:%M:%S")
```

**Finding:** [FILL IN]

### 0.3 Which sources mention the website?

```spl
index=botsv1 imreallynotbatman.com
| stats count by sourcetype
| sort - count
```

**Looking for:** which logs to start with.
**Finding:** [FILL IN]

---

## 1. Reconnaissance

**ATT&CK to check:** T1595.002 Active Scanning: Vulnerability Scanning

### 1.1 Who sends the most requests to the website?

```spl
index=botsv1 sourcetype=stream:http imreallynotbatman.com
| stats count by src_ip, dest_ip
| sort - count
```

**Looking for:** one or two sources with far more requests than the rest. The `dest_ip` is the web server's address.
**Finding:** [FILL IN]

### 1.2 What tool was the busiest source using?

```spl
index=botsv1 sourcetype=stream:http src_ip=<SCANNER_IP>
| stats count by http_user_agent
| sort - count
```

```spl
index=botsv1 sourcetype=stream:http src_ip=<SCANNER_IP>
| table _time uri src_headers
| head 20
```

**Looking for:** scanner names in the user agent or request headers. If `src_headers` is empty, open one event and read the raw request.
**Finding:** [FILL IN]

### 1.3 What did the IDS see from that source?

```spl
index=botsv1 sourcetype=suricata src_ip=<SCANNER_IP>
| stats count by alert.signature, alert.signature_id
| sort - count
```

**Looking for:** what the scanner was testing for, including any CVE numbers in the signature names.
**Finding:** [FILL IN]

### 1.4 What pages did the scanner hit?

```spl
index=botsv1 sourcetype=stream:http src_ip=<SCANNER_IP> dest_ip=<WEB_SERVER_IP>
| stats count by uri_path
| sort - count
| head 25
```

**Looking for:** paths that reveal what software runs the site and where its admin page is.
**Finding:** [FILL IN]

### 1.5 Where else does the scanner show up?

```spl
index=botsv1 <SCANNER_IP>
| stats count min(_time) AS first max(_time) AS last by sourcetype
| eval first=strftime(first, "%Y-%m-%d %H:%M:%S"), last=strftime(last, "%Y-%m-%d %H:%M:%S")
```

**Looking for:** every data source that saw this IP, and when activity started and stopped.
**Finding:** [FILL IN]

---

## 2. Initial access

**ATT&CK to check:** T1110.001 Brute Force: Password Guessing · T1078 Valid Accounts

### 2.1 Who is submitting forms to the web server?

```spl
index=botsv1 sourcetype=stream:http http_method=POST dest_ip=<WEB_SERVER_IP>
| stats count by src_ip, uri
| sort - count
```

**Looking for:** a login page receiving many POST requests from one source.
**Finding:** [FILL IN]

### 2.2 What usernames and passwords were tried?

```spl
index=botsv1 sourcetype=stream:http http_method=POST dest_ip=<WEB_SERVER_IP> form_data=*username*
| rex field=form_data "username=(?<username>[^&]+)"
| rex field=form_data "(?i)passw(?:or)?d=(?<password>[^&]+)"
| table _time src_ip http_user_agent username password
| sort _time
```

**Looking for:** which account was targeted and what the attempts look like.
**Finding:** [FILL IN]

### 2.3 How big and how fast was the attack?

```spl
index=botsv1 sourcetype=stream:http http_method=POST dest_ip=<WEB_SERVER_IP> form_data=*username*
| rex field=form_data "(?i)passw(?:or)?d=(?<password>[^&]+)"
| stats count AS attempts dc(password) AS unique_passwords min(_time) AS first max(_time) AS last by src_ip, http_user_agent
| eval minutes=round((last-first)/60, 1), first=strftime(first, "%Y-%m-%d %H:%M:%S"), last=strftime(last, "%Y-%m-%d %H:%M:%S")
| sort - attempts
```

**Looking for:** number of attempts, unique passwords, duration, and whether the user agent looks like a script.
**Finding:** [FILL IN]

### 2.4 Which password worked?

```spl
index=botsv1 sourcetype=stream:http http_method=POST dest_ip=<WEB_SERVER_IP> form_data=*username*
| rex field=form_data "(?i)passw(?:or)?d=(?<password>[^&]+)"
| stats count dc(src_ip) AS source_count values(src_ip) AS sources by password
| where count > 1
```

**Looking for:** a password that was tried during the attack and then used again, often from a different IP. That second login is likely the attacker getting in.
**Finding:** [FILL IN]

---

## 3. Actions on the server

**ATT&CK to check:** T1105 Ingress Tool Transfer · T1505.003 Server Software Component: Web Shell · T1059 Command and Scripting Interpreter

### 3.1 What files were uploaded?

```spl
index=botsv1 sourcetype=stream:http http_method=POST dest_ip=<WEB_SERVER_IP> "multipart/form-data"
| stats count by src_ip, part_filename{}
```

**Looking for:** executables or scripts uploaded through the website. If `part_filename{}` does not appear, open an event and look for `filename=` in the request.
**Finding:** [FILL IN]

### 3.2 Was the file run on the server?

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 "<UPLOADED_FILE>"
| rex field=_raw "MD5=(?<md5>[A-Fa-f0-9]{32})"
| table _time host ParentImage Image CommandLine md5
| sort _time
```

**Looking for:** Sysmon process creation (Event ID 1): which host ran it, what launched it, the command line, and the MD5 hash.
**Finding:** [FILL IN]

### 3.3 What are the rarest processes on the web server?

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 host=<WEB_SERVER_HOSTNAME>
| stats count by Image
| sort count
| head 20
```

**Looking for:** programs that ran only once or twice. Rare processes are a classic place to find attacker activity.
**Finding:** [FILL IN]

### 3.4 Did the file make network connections?

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3 "<UPLOADED_FILE>"
| table _time host Image dest_ip dest_port DestinationIp DestinationPort
| sort _time
```

**Looking for:** Sysmon network connections (Event ID 3) from the uploaded file. No results is also a finding.
**Finding:** [FILL IN]

---

## 4. Impact

**ATT&CK to check:** T1491.002 Defacement: External Defacement

### 4.1 What did the web server itself reach out to?

```spl
index=botsv1 sourcetype=stream:http src_ip=<WEB_SERVER_IP>
| fillnull value="-" site uri
| stats count by dest_ip, site, uri
| sort - count
```

```spl
index=botsv1 sourcetype=suricata src_ip=<WEB_SERVER_IP>
| fillnull value="-" http.hostname http.url
| stats count by dest_ip, http.hostname, http.url
| sort - count
```

**Looking for:** a web server should mostly answer requests, not make them. Outbound requests to unfamiliar hosts stand out.
**Finding:** [FILL IN]

### 4.2 Did the server download any images?

```spl
index=botsv1 sourcetype=stream:http src_ip=<WEB_SERVER_IP>
| regex uri="(?i)\.(jpe?g|png|gif)$"
| table _time dest_ip site uri
```

**Looking for:** an image pulled from an outside host, which could be what replaced the site's content.
**Finding:** [FILL IN]

### 4.3 What did the firewall log?

```spl
index=botsv1 sourcetype=fgt_utm <ATTACKER_DOMAIN>
| table _time srcip dstip url msg
```

**Looking for:** a second source confirming the same activity.
**Finding:** [FILL IN]

---

## 5. Infrastructure and timeline

### 5.1 Who looked up the attacker's domain?

```spl
index=botsv1 sourcetype=stream:dns <ATTACKER_DOMAIN>
| stats count by src, query{}
```

**Finding:** [FILL IN]

### 5.2 Attack timeline

```spl
index=botsv1 (src_ip=<SCANNER_IP> OR src_ip=<BRUTE_FORCE_IP> OR src_ip=<WEB_SERVER_IP>) (sourcetype=stream:http OR sourcetype=suricata)
| bin _time span=10m
| stats count values(sourcetype) AS sources by _time, src_ip
| sort _time
```

**Looking for:** the order of events, to build the timeline in the [incident report](../incident-report.md).
**Finding:** [FILL IN]
