# Detection: Password guessing against a web login page

## What it detects

One source sending more than 10 login attempts to a web login form within 5 minutes.

**MITRE ATT&CK:** T1110.001 Brute Force: Password Guessing

## Search

```spl
index=botsv1 sourcetype=stream:http http_method=POST form_data=*username*
| rex field=form_data "(?i)passw(?:or)?d=(?<password>[^&]+)"
| bin _time span=5m
| stats count AS attempts dc(password) AS unique_passwords values(uri) AS login_pages by _time, src_ip, dest_ip
| where attempts > 10
| sort - attempts
```

**How it works:** pulls login submissions from HTTP traffic, extracts the password field, groups the attempts into 5-minute windows per source, and keeps any window with more than 10 attempts.

## Alert settings

| Setting | Value |
|---|---|
| Title | Web login password guessing |
| Alert type | Scheduled, cron `*/5 * * * *` (every 5 minutes) |
| Time range | Last 5 minutes |
| Trigger condition | Number of results is greater than 0 |
| Throttle | Suppress results for the same `src_ip` for 60 minutes |
| Action | Add to Triggered Alerts, severity High |

To create it: run the search, then **Save As → Alert** and enter the settings above.

## Testing on historical data

The BOTS v1 events are from 2016, so the live schedule finds nothing. To test the logic:

1. Run the search with the time range set to **All time**.
2. Results: [FILL IN: how many 5-minute windows matched, which source, and the peak attempts in one window]
3. Screenshot: `screenshots/alert-results.png`

## Tuning notes

- **Threshold:** [FILL IN: was 10 attempts in 5 minutes the right line? Did any normal sources cross it?]
- **Expected false positives:** users who mistype a password several times, load or uptime tests that hit the login page, password managers retrying.
- **Possible improvements:** count only failed logins (by HTTP response or application log), add a separate rule for one source trying many usernames, and allow-list known scanners.

## Production use

Replace `index=botsv1 sourcetype=stream:http` with the organization's web, proxy or WAF data, and confirm the form field names for the real login page.

## Splunk Free note

Alerts stop triggering when the Enterprise trial switches to the Free license. Build and test this alert during the trial.
