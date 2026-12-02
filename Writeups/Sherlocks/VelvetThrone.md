# VelvetThrone DFIR Investigation Writeup

## 1. Executive Summary

**Incident:** Axiom Financial Partners ($4.2B AUM private equity firm) suffered an intrusion attributed via covert channel signaling to **UNC3944**.
**Attack Vector:** The threat actor initiated an **MFA push bombing (MFA fatigue)** campaign against user `kyle.morrison` via Okta from IP `45.33.32.156`. Once MFA was approved, the attacker authenticated to the Axiom VPN Portal, accessed workstation `EXEC-WKSTN-01` (`10.10.20.15`), and installed a custom Go-based backdoor (`ProxyHealth.exe`) disguised as a legitimate Windows service (`ProxyHealthSvc`, MITRE ATT&CK `T1543.003`).

The implant beaconed over HTTPS to `proxy-health-api.azurecloud-monitor.com` (`193.42.33.114`) using **RC4** encryption keyed with `SHA1("<HOSTNAME>_<C_DRIVE_VOLUME_SERIAL>")`. The attacker abused Microsoft Sysinternals **ProcDump** (`procdump.exe`) to dump `lsass.exe` memory, harvesting credentials for the SharePoint service account `svc_sharepoint_farm`. Using these credentials, the attacker pivoted to `10.10.20.30`, accessed 300 sensitive M&A documents (~30.44 GB) from SharePoint, staged them into a compressed archive (`axiom_q1_portfolio.7z`, ~25 GB), and exfiltrated the archive in 47 × 512 MB chunks via HTTP `PUT` to `blob-sync-backup.s3-azure-cdn.com` (`193.42.33.118`). Finally, the implant transmitted a covert XOR-encoded DNS message (`UNC3944_AXIOM_PWNED`).

---

## 2. Toolkit & Environment Requirements

Every step in this investigation can be completed with lightweight, cross-platform CLI tools and Python 3, or with standard DFIR analysis suites.

| Category | Primary Tools Used | Alternative DFIR Tools | Purpose |
| :--- | :--- | :--- | :--- |
| **JSON Log Analysis** | **Python 3** (`json`, `collections`, `re`) | `jq`, Splunk, ELK/Kibana, Timesketch | Parsing Okta, Sysmon, Windows Security, SharePoint, NetFlow, and DNS JSON logs |
| **Text / Proxy Logs** | **Python 3**, PowerShell (`Select-String`) | `grep` / `ripgrep` (`rg`), `awk`, Notepad++ | Searching Squid-format `proxy_access_log.txt` |
| **Static Malware Analysis** | **Python 3**, `strings` output (`proxyhealth_strings.json`) | Sysinternals `strings`, PE-bear, Detect It Easy (DiE), Ghidra, IDA Free | Inspecting PE headers, Go imports, C2 config strings, and XOR/crypto constants |
| **Cryptanalysis & Decoding** | **Python 3** (`hashlib`, custom RC4 & XOR scripts) | **CyberChef**, `xxd` / `hexdump`, HxD | Inspecting `c2_session_capture.bin`, deriving RC4 key, decrypting C2 payload, decoding DNS hex/XOR |

---

## 3. Attack Chain Reconstruction

```mermaid
flowchart LR
    A["Okta MFA Push Bombing<br/>45.33.32.156 -> kyle.morrison"] --> B["VPN Login & Access<br/>EXEC-WKSTN-01 (10.10.20.15)"]
    B --> C["Implant & Persistence<br/>ProxyHealth.exe / ProxyHealthSvc<br/>(T1543.003)"]
    C --> D["RC4 C2 Beaconing<br/>proxy-health-api.azurecloud-monitor.com"]
    D --> E["LSASS Dump (procdump)<br/>Harvest svc_sharepoint_farm"]
    E --> F["Lateral Pivot<br/>10.10.20.30 & SharePoint Collection"]
    F --> G["Stage & Exfiltrate<br/>axiom_q1_portfolio.7z -> blob-sync-backup.s3-azure-cdn.com"]
    G --> H["Covert DNS Channel<br/>XOR 0x17 -> UNC3944_AXIOM_PWNED"]
```

### Chronological Timeline (Normalized to UTC)

> **Forensic Note on Timestamps:** `windows_security_events.json` logs timestamps in local time (**UTC-6**), whereas `okta_system_log.json`, `sysmon_events.json`, `sharepoint_audit_log.json`, `dns_resolver_log.json`, and `netflow_data.json` record timestamps in **UTC**. For example, `ProxyHealth.exe` execution occurs at `03:31:17` in Windows Security logs and `09:31:17` in Sysmon.

| Timestamp (UTC) | Source | Event Description |
| :--- | :--- | :--- |
| `2024-03-15 08:10:00` – `08:21:55` | Okta | MFA push bombing campaign against `kyle.morrison@axiomfp.com` (multiple rejected Okta Verify pushes) |
| `2024-03-15 08:22:14` | Okta | Victim approves MFA push (`user.authentication.auth_via_mfa: SUCCESS`) from `45.33.32.156` |
| `2024-03-15 08:23:01` | Okta | Attacker starts session on `Axiom VPN Portal` from `45.33.32.156` |
| `2024-03-15 09:31:17` | Sysmon / Security (4688) | `msiexec.exe` installs `ProxyHealthSetup.msi` and executes `C:\Windows\System32\ProxyHealth.exe --service` on `EXEC-WKSTN-01` |
| `2024-03-15 09:31:45` | Security (4697) | Persistence established via Windows Service `ProxyHealthSvc` (`LocalSystem`, Auto-start) |
| `2024-03-15 09:32:45` | Sysmon (EID 1) | `ProxyHealth.exe` runs `wmic logicaldisk get volumeserialnumber,deviceid` (retrieves `C:` serial `4B7A2C9E`) |
| `2024-03-15 09:33:01` | Sysmon (EID 3, 22) | Implant resolves and beacons to `proxy-health-api.azurecloud-monitor.com` (`193.42.33.114:443`) |
| `2024-03-15 10:14:22` | Sysmon / Security (4688) | `ProxyHealth.exe` runs `procdump.exe -ma lsass.exe C:\Windows\Temp\lsass.dmp` |
| `2024-03-15 10:15:00` – `10:54:52` | SharePoint Audit | `svc_sharepoint_farm@axiomfp.com` accesses 300 sensitive M&A files (~30.44 GB) from `10.10.20.30` |
| `2024-03-15 10:22:44` – `10:25:44` | Security (4776, 4624) | NTLM authentication and lateral logons using `svc_sharepoint_farm` involving `EXEC-WKSTN-01`, `SHAREPOINT01`, and `10.10.20.30` |
| `2024-03-15 11:02:33` – `12:37:00` | NetFlow / Proxy | `10.10.20.30` uploads 47 × 512 MB chunks of `axiom_q1_portfolio.7z` via HTTPS `PUT` to `blob-sync-backup.s3-azure-cdn.com` (`193.42.33.118`) |
| `2024-03-15 11:28:08` – `11:31:50` | DNS Resolver | `10.10.20.15` sends 19 covert DNS queries (`<hex>.t.proxy-health-api.azurecloud-monitor.com`) spelling `UNC3944_AXIOM_PWNED` |

---

## 4. Step-by-Step Investigation Walkthrough

### Tasks 1 & 2 — Initial Access: MFA Push Bombing & Attacker IP

* **Task 1:** What is the username of the account compromised via MFA push bombing?
* **Task 2:** What is the attacker's source IP address used for the initial MFA bombing and subsequent VPN login?
* **Evidence File:** `evidence/okta_system_log.json`
* **Required Tools:** Python 3 (`json`, `collections.Counter`) or `jq`

#### Methodology
Aggregate non-`SUCCESS` outcomes by user in `okta_system_log.json` to spot an anomalous cluster of MFA rejections, then inspect all chronologically sorted events for that account.

```python
import json
from collections import Counter

with open("evidence/okta_system_log.json", encoding="utf-8") as f:
    okta = json.load(f)

failures = Counter(
    e["actor"]["login"]
    for e in okta
    if e.get("outcome", {}).get("result") != "SUCCESS"
)
print("Top failure accounts:", failures.most_common(5))

kyle = sorted(
    [e for e in okta if "kyle.morrison" in str(e.get("actor", {}))],
    key=lambda x: x["published"]
)
for e in kyle:
    print(e["published"], e["eventType"], e["outcome"]["result"],
          e["outcome"].get("reason"), e["client"]["ipAddress"],
          [t["displayName"] for t in e.get("target", [])])
```

*Alternative (`jq`):*
```bash
jq -r '.[] | select(.actor.login == "kyle.morrison@axiomfp.com") | [.published, .eventType, .outcome.result, .client.ipAddress] | @tsv' evidence/okta_system_log.json | sort
```

#### Findings
`kyle.morrison@axiomfp.com` had 19 non-success events (far higher than any other user). Between `08:10:00Z` and `08:21:55Z`, the account was bombarded with Okta Verify push challenges, rejecting 8 consecutive MFA requests (`User rejected Okta Verify push notification`) originating from `45.33.32.156`. At `08:22:14.337Z`, the user finally accepted the push, followed at `08:23:01.112Z` by a successful VPN login (`user.session.start` on `Axiom VPN Portal`) from the same IP.

* **Task 1 Answer:** `kyle.morrison`
* **Task 2 Answer:** `45.33.32.156`

---

### Tasks 3, 4, & 5 — Implant Discovery, Encryption Algorithm, & C2 Domain

* **Task 3:** What is the filename of the backdoor/implant dropped on the compromised workstation?
* **Task 4:** What symmetric encryption algorithm does the malware use for C2 communications?
* **Task 5:** What is the full C2 domain the implant beacons to?
* **Evidence Files:** `evidence/proxyhealth_strings.json`, `evidence/proxyhealth.bin`, `evidence/sysmon_events.json`
* **Required Tools:** Python 3, `strings` (pre-extracted in `proxyhealth_strings.json`), `file`/hex viewer (e.g., `xxd`)

#### Methodology
1. Inspect the metadata and strings in `proxyhealth_strings.json` (and verify `proxyhealth.bin` starts with the `MZ` PE header).
2. Correlate the binary name against Sysmon Event ID 1 (Process Creation), Event ID 22 (DNS Query), and Event ID 3 (Network Connection).

```python
import json

with open("evidence/proxyhealth_strings.json", encoding="utf-8") as f:
    sdata = json.load(f)

print("Filename:", sdata["filename"])
for s in sdata["strings"]:
    if any(k in s.lower() for k in ["rc4", "arcfour", "azurecloud", "proxy-health", "xor", "wmic"]):
        print("  String:", s)

with open("evidence/sysmon_events.json", encoding="utf-8") as f:
    sysmon = json.load(f)

for e in sysmon:
    if "proxyhealth.exe" in str(e.get("Image", "")).lower() and e["EventID"] in (1, 3, 22):
        print(e["TimeCreated"], "EID:", e["EventID"], e.get("CommandLine") or e.get("QueryName") or e.get("DestinationHostname"))
        if e["EventID"] == 3:
            break
```

#### Findings
* `proxyhealth_strings.json` lists `"filename": "ProxyHealth.exe"`, dropped to `C:\Windows\System32\ProxyHealth.exe`.
* Notable strings extracted from the Go PE64 binary include:
  * `crypto/rc4`, `golang.org/x/crypto/rc4`, `arcfour stream cipher`
  * `crypto/sha1`, `sha1.New`
  * `wmic logicaldisk get volumeserialnumber,deviceid`
  * `proxy-health-api` & `azurecloud-monitor.com`
  * `covert_dns_xor_key=0x17`
* Sysmon Event IDs 22 and 3 confirm `ProxyHealth.exe` repeatedly queries and connects over TCP/443 to `proxy-health-api.azurecloud-monitor.com` (`193.42.33.114`).

* **Task 3 Answer:** `ProxyHealth.exe`
* **Task 4 Answer:** `RC4`
* **Task 5 Answer:** `proxy-health-api.azurecloud-monitor.com`

---

### Task 6 — Persistence Mechanism (MITRE ATT&CK ID)

* **Task 6:** Which persistence technique was used to ensure the implant remained active on the system? (MITRE ATT&CK TECHNIQUE ID)
* **Evidence File:** `evidence/windows_security_events.json`
* **Required Tools:** Python 3 (`json`) or `jq` / Windows Event Log parser

#### Methodology
Filter `windows_security_events.json` for service installation events (**Event ID 4697** — *A service was installed in the system*) and process creation (**Event ID 4688**).

```python
import json

with open("evidence/windows_security_events.json", encoding="utf-8") as f:
    sec = json.load(f)

for e in sec:
    if e.get("EventID") == 4697:
        print(e["TimeCreated"], e["Computer"], e["EventData"])
```

#### Findings
At `2024-03-15T03:31:45` (local) / `09:31:45Z`, `kyle.morrison` created a new auto-start (`ServiceStartType: 2`) Windows Service running as `LocalSystem`:
* **ServiceName:** `ProxyHealthSvc`
* **ServiceFileName:** `C:\Windows\System32\ProxyHealth.exe --service`

This maps directly to MITRE ATT&CK **T1543.003** (*Create or Modify System Process: Windows Service*).

* **Task 6 Answer:** `T1543.003`

---

### Tasks 7, 8, & 9 — Credential Dumping, Harvested Service Account, & Compromised Hostname

* **Task 7:** Which legitimate Microsoft tool did the attacker abuse to dump the LSASS process memory for credential theft?
* **Task 8:** What service account credentials were harvested from the LSASS memory dump? (username only)
* **Task 9:** What is the NetBIOS hostname of the initially compromised machine?
* **Evidence Files:** `evidence/sysmon_events.json`, `evidence/windows_security_events.json`, `evidence/sharepoint_audit_log.json`
* **Required Tools:** Python 3 (`json`, `re`) or `grep`/`jq`

#### Methodology
1. Inspect child processes spawned by `ProxyHealth.exe` in Sysmon Event ID 1 on the compromised workstation.
2. Search `windows_security_events.json` and `sharepoint_audit_log.json` for service account (`svc_*`) authentication immediately following the LSASS dump.

```python
import json

with open("evidence/sysmon_events.json", encoding="utf-8") as f:
    sysmon = json.load(f)

for e in sysmon:
    if e.get("EventID") == 1 and "proxyhealth.exe" in str(e.get("ParentImage", "")).lower():
        print(e["TimeCreated"], e["Computer"], e["Image"], "->", e["CommandLine"])

with open("evidence/windows_security_events.json", encoding="utf-8") as f:
    sec = json.load(f)

for e in sec:
    if "svc_sharepoint" in json.dumps(e).lower() and e["EventID"] in (4624, 4776):
        print(e["TimeCreated"], "EID:", e["EventID"], e["Computer"], e["EventData"])
```

#### Findings
* **Hostname (Task 9):** All initial implant execution, service creation, and LSASS dumping occurred on NetBIOS host **`EXEC-WKSTN-01`** (`10.10.20.15`).
* **LSASS Dumping Tool (Task 7):** At `2024-03-15T10:14:22Z`, `ProxyHealth.exe` spawned Microsoft Sysinternals **`procdump`** (`C:\Windows\Temp\procdump.exe`):
  ```text
  procdump.exe -ma lsass.exe C:\Windows\Temp\lsass.dmp
  ```
* **Harvested Account (Task 8):** Following the dump, NTLM authentication (Event ID 4776 on `DC01`) and network logons (Event ID 4624, Logon Type 3 on `SHAREPOINT01`) show **`svc_sharepoint_farm`** authenticating from `EXEC-WKSTN-01` (`10.10.20.15`).

* **Task 7 Answer:** `procdump`
* **Task 8 Answer:** `svc_sharepoint_farm`
* **Task 9 Answer:** `EXEC-WKSTN-01`

---

### Task 10 — C: Drive Volume Serial Number

* **Task 10:** What is the volume serial number of the C: drive on the compromised machine, as used in the RC4 key derivation?
* **Evidence File:** `evidence/sysmon_events.json`
* **Required Tools:** Python 3 or `grep` / `jq`

#### Methodology
Examine the Sysmon event where `ProxyHealth.exe` invoked `WMIC.exe` to query disk serial numbers (`wmic logicaldisk get volumeserialnumber,deviceid`).

```python
import json

with open("evidence/sysmon_events.json", encoding="utf-8") as f:
    sysmon = json.load(f)

for e in sysmon:
    if "volumeserialnumber" in json.dumps(e).lower():
        print(json.dumps(e, indent=2))
```

#### Findings
At `2024-03-15T09:32:45Z`, `ProxyHealth.exe` executed `wmic logicaldisk get volumeserialnumber,deviceid`, capturing the `Details` field:
```text
DeviceID  VolumeSerialNumber
C:        4B7A2C9E
D:        A81F30C2
```

* **Task 10 Answer:** `4B7A2C9E`

---

### Task 11 — Internal Lateral Pivot IP Address

* **Task 11:** What internal IP address did the attacker pivot to after obtaining the SharePoint service account credentials?
* **Evidence Files:** `evidence/windows_security_events.json`, `evidence/sharepoint_audit_log.json`, `evidence/netflow_data.json`
* **Required Tools:** Python 3 (`json`) or `jq`

#### Methodology
Track where `svc_sharepoint_farm` authenticated and which internal IP subsequently performed mass SharePoint downloads and external exfiltration.

```python
import json
from collections import Counter

with open("evidence/sharepoint_audit_log.json", encoding="utf-8") as f:
    sp = json.load(f)

ips = Counter(
    e["ClientIP"] for e in sp
    if "svc_sharepoint_farm" in str(e.get("UserId", "")).lower()
)
print("SharePoint audit ClientIPs for svc_sharepoint_farm:", ips)
```

#### Findings
* Windows Security Event ID 4624 (`04:25:44` local / `10:25:44Z`) logs `svc_sharepoint_farm` authenticating with IP `10.10.20.30`.
* All **300** `FileAccessed` events by `svc_sharepoint_farm@axiomfp.com` in `sharepoint_audit_log.json` (totaling **30.44 GB** of sensitive M&A documents) originated from **`10.10.20.30`**.
* `netflow_data.json` and `proxy_access_log.txt` confirm `10.10.20.30` subsequently exfiltrated ~25 GB of staged data.

* **Task 11 Answer:** `10.10.20.30`

---

### Tasks 12 & 13 — Decrypting the C2 Session Capture & Identifying the Staged Archive

* **Task 12:** Decrypt the captured C2 beacon (`c2_session_capture.bin`) using the derived RC4 key. What command was issued to the implant?
* **Task 13:** What is the filename of the archive created to stage the exfiltrated data?
* **Evidence Files:** `evidence/c2_session_capture.bin`, `evidence/pentest_report_2023.json`, `evidence/proxyhealth_strings.json`
* **Required Tools:** Python 3 (`hashlib`) or **CyberChef** + `xxd` / hex editor

#### Methodology
1. Inspect the raw bytes of `c2_session_capture.bin`:
   * Total length: 123 bytes.
   * First 8 bytes: `43 32 53 45 53 53 01 00` = ASCII `"C2SESS\x01\x00"` (magic header + version).
   * Remaining 115 bytes: RC4 ciphertext.
2. From `proxyhealth_strings.json` (`crypto/rc4`, `sha1.New`, `wmic logicaldisk get volumeserialnumber,deviceid`) and the historical clue in `pentest_report_2023.json` (`SHA1(hostname + volume_serial)`), derive the 20-byte SHA-1 digest of `EXEC-WKSTN-01_4B7A2C9E` and decrypt bytes `[8:]` using standard RC4 (KSA + PRGA).

```python
import hashlib

def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

with open("evidence/c2_session_capture.bin", "rb") as f:
    raw = f.read()

print("Header:", raw[:8])
key = hashlib.sha1(b"EXEC-WKSTN-01_4B7A2C9E").digest()
plaintext = rc4(key, raw[8:]).decode("utf-8")
print("Decrypted C2 JSON:", plaintext)
```

*Alternative (CyberChef):*
1. Load `c2_session_capture.bin` -> **Drop bytes** (`Start: 0`, `Length: 8`).
2. Compute raw SHA-1 of `EXEC-WKSTN-01_4B7A2C9E` (`d8...` hex).
3. Apply **RC4** with the SHA-1 hex key (`Input format: Raw`, `Output format: Raw`).

#### Findings
Decryption produces valid JSON:
```json
{
  "session": "2a4f1b9c",
  "cmd": "COMPRESS_AND_STAGE",
  "target": "axiom_q1_portfolio.7z",
  "bytes": 24999591936,
  "status": 200
}
```

* **Task 12 Answer:** `COMPRESS_AND_STAGE`
* **Task 13 Answer:** `axiom_q1_portfolio.7z`

---

### Task 14 — Exfiltration Endpoint Domain

* **Task 14:** What is the full domain name the attacker used as the exfiltration endpoint to upload the staged archive?
* **Evidence Files:** `evidence/proxy_access_log.txt`, `evidence/netflow_data.json`, `evidence/dns_resolver_log.json`
* **Required Tools:** Python 3, `grep` / `Select-String`

#### Methodology
Search `proxy_access_log.txt` for traffic from the pivot IP `10.10.20.30` or the archive name `axiom_q1_portfolio.7z`.

```powershell
Select-String -Path "evidence\proxy_access_log.txt" -Pattern "axiom_q1_portfolio" | Select-Object -First 5
```

```python
with open("evidence/proxy_access_log.txt", encoding="utf-8") as f:
    exfil = [line.strip() for line in f if "axiom_q1_portfolio" in line]

print(f"Total chunk uploads: {len(exfil)}")
print("Sample:", exfil[0])
```

#### Findings
`10.10.20.30` performed **47** HTTP `PUT` requests of `536,870,912` bytes (512 MB) each to `193.42.33.118`:
```text
1710504258.352 88462 10.10.20.30 TCP_MISS/200 536870912 PUT https://blob-sync-backup.s3-azure-cdn.com/uploads/axiom_q1_portfolio.7z.0032 DIRECT/193.42.33.118 application/octet-stream
```

* **Task 14 Answer:** `blob-sync-backup.s3-azure-cdn.com`

---

### Task 15 — Decoding the Covert DNS Channel

* **Task 15:** Decode the covert message hidden in DNS subdomain queries found in the DNS resolver log. What is the full decoded string?
* **Evidence Files:** `evidence/dns_resolver_log.json`, `evidence/proxyhealth_strings.json`
* **Required Tools:** Python 3 (`json`) or `jq` + **CyberChef**

#### Methodology
1. Recall the constant discovered during static analysis (`proxyhealth_strings.json`): `covert_dns_xor_key=0x17`.
2. Filter `dns_resolver_log.json` for deep subdomain queries targeting the C2 domain (`*.t.proxy-health-api.azurecloud-monitor.com`).
3. Extract the 8-hex-character subdomain label from each of the 19 chronological queries. The first byte (first 2 hex characters) of each label is the ASCII character XORed with `0x17` (the remaining 3 bytes act as random nonce/cache-busting padding).

```python
import json

with open("evidence/dns_resolver_log.json", encoding="utf-8") as f:
    dns = json.load(f)

covert = sorted(
    [d for d in dns if ".t.proxy-health-api.azurecloud-monitor.com" in d.get("query_name", "")],
    key=lambda x: x["timestamp"]
)

decoded = "".join(
    chr(int(d["query_name"].split(".")[0][:2], 16) ^ 0x17)
    for d in covert
)
print(f"Queries found: {len(covert)}")
print("Decoded message:", decoded)
```

#### Findings
Decoding the first byte of each of the 19 labels (`42`, `59`, `54`, `24`, `2e`, `23`, `23`, `48`, `56`, `4f`, `5e`, `58`, `5a`, `48`, `47`, `40`, `59`, `52`, `53`) with XOR key `0x17` reveals the threat actor's signature:

* **Task 15 Answer:** `UNC3944_AXIOM_PWNED`

---

## 5. Red Herrings & Distractors Identified

Real-world DFIR packages contain background noise and decoys; filtering these out prevented false attribution:

| Artifact | Decoy / Noise Content | Why It Was Ruled Out |
| :--- | :--- | :--- |
| `threat_intel_apt28.json` | APT28 / Fancy Bear IOCs (`193.42.33.100`, Zebrocy) | Overlaps with the `/24` IP block as a false flag; actual covert DNS signature confirms **UNC3944**. |
| `pentest_report_2023.json` | 2023 SecureWorks Red Team (`HealthMonitorSvc.exe`, `health-monitor-api.azure-ops-cdn.net`) | Authorized August 2023 exercise; useful as a structural hint for RC4+SHA1 key derivation, but distinct from the March 2024 `ProxyHealth.exe` breach. |
| `vulnerability_scan_2024.json` | Critical CVEs (e.g., Fortinet `CVE-2024-21762`) | Explicitly patched / not deployed; entry was MFA push fatigue. |
| `defender_alerts.json` | Adware/PUAs (`Shopperz`, `Conduit`, `CandyOpen`) & Red Team `mimikatz.exe` | Unrelated commodity PUAs and quarantined red team tools. |
| `sysmon_events.json` (TXT EID 22) | `*.dns.proxy-health-api.azurecloud-monitor.com` (`OINEPW49UM_D_ACN34X`) | Decoy TXT queries at `12:30:00Z`; the real covert channel is in `dns_resolver_log.json` under `*.t.proxy-health-api.azurecloud-monitor.com`. |

---

## 6. Quick Reference: All Answers & IOCs

| Task | Topic | Answer |
| :---: | :--- | :--- |
| **1** | Compromised Okta Username | `kyle.morrison` |
| **2** | Attacker MFA Bombing / VPN IP | `45.33.32.156` |
| **3** | Implant Filename | `ProxyHealth.exe` |
| **4** | C2 Encryption Algorithm | `RC4` |
| **5** | C2 Domain | `proxy-health-api.azurecloud-monitor.com` |
| **6** | Persistence MITRE ATT&CK ID | `T1543.003` |
| **7** | LSASS Dumping Tool | `procdump` |
| **8** | Harvested Service Account | `svc_sharepoint_farm` |
| **9** | Compromised Hostname | `EXEC-WKSTN-01` |
| **10** | C: Drive Volume Serial Number | `4B7A2C9E` |
| **11** | Lateral Pivot Internal IP | `10.10.20.30` |
| **12** | Decrypted C2 Command | `COMPRESS_AND_STAGE` |
| **13** | Staged Exfiltration Archive | `axiom_q1_portfolio.7z` |
| **14** | Exfiltration Endpoint Domain | `blob-sync-backup.s3-azure-cdn.com` |
| **15** | Decoded Covert DNS String | `UNC3944_AXIOM_PWNED` |

### Key Indicators of Compromise (IOCs)
* **Implant SHA-256 (`ProxyHealth.exe`):** `AF3FE32BC20D675D7A0A9932BCE15BB2C2BD17C29CC4DA2A2BDBD0AB85C43678`
* **Attacker External IPs:** `45.33.32.156` (Initial Access/VPN), `193.42.33.114` (C2), `193.42.33.118` (Exfiltration)
* **Malicious Domains:** `proxy-health-api.azurecloud-monitor.com`, `blob-sync-backup.s3-azure-cdn.com`
* **Host Artifacts:** `C:\Windows\System32\ProxyHealth.exe`, `C:\ProgramData\Microsoft\ProxyHealth\config.enc`, `C:\Windows\Temp\procdump.exe`, `C:\Windows\Temp\lsass.dmp`, Service `ProxyHealthSvc`
