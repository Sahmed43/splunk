# Lab setup

How to rebuild this lab on your own computer.

## 1. Requirements

- A 64-bit computer running Windows, macOS or Linux, or a virtual machine
- At least 8 GB of RAM (16 GB is more comfortable)
- Free disk space: about 1 GB for the attack-only dataset, or about 20 GB for the full dataset (6.1 GB download, roughly 9 GB once extracted)

## 2. Install Splunk Enterprise

1. Create a free account at [splunk.com](https://www.splunk.com).
2. Download Splunk Enterprise for your operating system from **Free Trials and Downloads**.
3. Install it, then open Splunk Web at `http://localhost:8000`.

Splunk starts on an Enterprise trial license and switches to the Free license when the trial ends. **On the Free license, alerts stop triggering**, so build and test the alert in [`detections/`](../detections/brute-force-alert.md) during the trial. Searches, reports and dashboards keep working.

## 3. Install the add-ons BOTS v1 needs

The add-ons give the data its field names, such as `src_ip` and `alert.signature`. Install them from **Apps → Find More Apps**, or download them from Splunkbase and use **Apps → Manage Apps → Install app from file**.

| Add-on | Version used to build the dataset | Splunkbase |
|---|---|---|
| Fortinet FortiGate Add-on for Splunk | 1.3 | [app 2846](https://splunkbase.splunk.com/app/2846) |
| Splunk Add-on for Tenable | 5.0.0 | [app 1710](https://splunkbase.splunk.com/app/1710) |
| Splunk Stream Add-on and Splunk App for Stream | 7.1.1 (6.6.1 is no longer available) | [app 1809](https://splunkbase.splunk.com/app/1809) |
| Splunk Add-on for Microsoft Windows | 4.8.3 | [app 742](https://splunkbase.splunk.com/app/742) |
| TA-Suricata | 2.3 | [app 2760](https://splunkbase.splunk.com/app/2760) |
| Microsoft Sysmon Add-on | 3.2.3 | [app 1914](https://splunkbase.splunk.com/app/1914) |
| URL Toolbox | 1.6 | [app 2734](https://splunkbase.splunk.com/app/2734) |

Newer versions may or may not work with this older dataset. If a search returns events but a field is missing, the add-on for that sourcetype is the first thing to check.

## 4. Download and install the dataset

Download links are on the official repository: [github.com/splunk/botsv1](https://github.com/splunk/botsv1).

| Option | Size | Use it when |
|---|---|---|
| Full, pre-indexed (recommended) | about 6.1 GB compressed | You want normal traffic mixed in with the attack, which is closer to real SOC work |
| Attack-only, pre-indexed | about 135 MB compressed | Your computer is short on space or memory |

1. Extract the `.tgz` file into Splunk's apps folder:
   - Windows: `C:\Program Files\Splunk\etc\apps\`
   - macOS: `/Applications/Splunk/etc/apps/`
   - Linux: `/opt/splunk/etc/apps/`

   On Windows 10 or 11 you can extract it from a Command Prompt opened as administrator:

   ```
   tar -xzf botsv1_data_set.tgz -C "C:\Program Files\Splunk\etc\apps"
   ```

2. Restart Splunk: **Settings → Server controls → Restart Splunk**.

Because the data arrives already indexed, loading it does not count against the license's daily data limit.

## 5. Check that it worked

Set the time picker to **All time** and run:

```
| tstats count where index=botsv1 by sourcetype
```

You should see a list of sourcetypes that includes `stream:http`, `suricata` and `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`.

## 6. Tips

- **Always search All time**, or add `earliest=0` to the search. The events are from August 2016, so the default time range returns nothing.
- Start broad, then narrow: search a term, look at **Interesting Fields** on the left, then add filters.
- Save useful searches with **Save As → Report** so you can rerun them.

## No home lab?

TryHackMe's **Incident Handling With Splunk** room (premium) runs the same BOTS v1 web server scenario in a hosted Splunk instance, so nothing needs to be installed.
