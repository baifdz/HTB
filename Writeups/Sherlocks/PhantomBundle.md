# PhantomBundle — DFIR Investigation Writeup

## Case Overview

A targeted mobile phishing campaign affected **S1rBank** customers across the Middle East. Initial compromise began via a WhatsApp social engineering lure directing the victim to a spoofed Google Play Store page hosting a malicious downloader (**SubHub Pro**). The downloader fetched and installed a second-stage Android banking trojan masquerading as `com.andorid.systemui`, which leveraged an Accessibility Service, persistent foreground execution, AES-CTR encrypted C2 communications, fake urgent bank alerts, and a deceptive login overlay to harvest customer credentials.

### Evidence Provided

| File | Description |
| :--- | :--- |
| `android_triage.tar.gz` | Extracted Android `/data` partition triage archive |
| `capture.pcap` | Network packet capture covering post-infection C2 traffic |

---

## Master Toolset Summary

| Category | Recommended Tools |
| :--- | :--- |
| **Archive Extraction** | `tar`, `7-Zip`, or `gzip` |
| **SQLite Forensics** | `sqlite3` CLI, **DB Browser for SQLite**, or Python (`sqlite3`) |
| **WhatsApp Backup Decryption** | `wa-crypt-tools` (`wadecrypt`), `WhatsApp-Chat-Exporter`, or Python (`cryptography` + `zlib`) |
| **Web / Offline Cache Analysis** | Text editor, browser, or Python (`re`) |
| **Android APK Reverse Engineering** | `jadx` / `jadx-gui`, `apktool`, `dexdump`, or Python (`zipfile`, `struct`) |
| **Encoding & Obfuscation Analysis** | **CyberChef** or Python (`base64`) |
| **Network Traffic Analysis & Decryption** | **Wireshark**, `tshark`, or Python (`scapy` / `struct` + `cryptography`) |
| **Threat Framework Mapping** | [MITRE ATT&CK for Mobile](https://attack.mitre.org/matrices/mobile/) |

---

## Initial Triage & Preparation

**Tools Required:** `tar`, `7-Zip`

Extract the Android triage archive to inspect the device filesystem:

```bash
mkdir extracted
tar -zxvf android_triage.tar.gz -C extracted
```

Inspect `data/system/packages.xml` to identify third-party / suspicious applications installed on the device:
- `com.whatsapp`
- `com.service.subhubpro` (Stage 1 downloader)
- `com.andorid.systemui` (Stage 2 banking trojan — typosquatted `com.android.systemui`)

Also check `data/property/persistent_properties` to establish device timezone context:
- `persist.sys.timezone`: `Africa/Cairo` (UTC+2)

---

## Task-by-Task Walkthrough

---

### Task 1: Phishing Phone Number

> **Question:** What is the phone number that was used for phishing the victim?

**Tools Required:** `sqlite3` / DB Browser for SQLite, `wa-crypt-tools` (or Python)

**Steps:**
1. Check the victim's own registered WhatsApp number in `data/data/com.whatsapp/shared_prefs/register_phone_prefs.xml`:
   - `country_code`: `20`
   - `phone_number`: `1515464468` (`+201515464468`)
2. Inspect `data/data/com.whatsapp/databases/wa.db` (`wa_contacts` table) and `msgstore.db` (`jid` table):
   ```sql
   SELECT jid FROM wa_contacts;
   SELECT _id, user, server, raw_string FROM jid;
   ```
3. Only one external user contact exists alongside the victim's account: `201552869660@s.whatsapp.net`. Cross-referencing the decrypted WhatsApp backup (`msgstore.db.crypt14`, see Task 3) confirms that the phishing lure originated from this contact.

**Answer:** `+201552869660`

---

### Task 2: Last Visit to the Phishing Site

> **Question:** When did the victim last visit the phishing site? (`YYYY-MM-DD hh:mm:ss`)

**Tools Required:** `sqlite3` / DB Browser for SQLite, Python (WebKit/Chrome timestamp conversion)

**Steps:**
1. Open Chrome's history database at `data/data/com.android.chrome/app_chrome/Default/History`.
2. Query the `urls` and `visits` tables, converting Chrome's WebKit timestamp (microseconds since `1601-01-01 00:00:00 UTC`):
   ```sql
   SELECT
       datetime(v.visit_time / 1000000 - 11644473600, 'unixepoch') AS visit_utc,
       u.url,
       u.title
   FROM visits v
   JOIN urls u ON v.url = u.id
   ORDER BY v.visit_time ASC;
   ```
3. The phishing URL `https://play-google.hrzn.run/` (`SubHub Pro - Apps on Google Play`) was visited four times:
   - `2026-02-21 03:32:31`
   - `2026-02-21 03:32:39`
   - `2026-02-21 03:35:36`
   - `2026-02-21 03:35:41` *(last visit, UTC)*

*(Note: In the device's local timezone `Africa/Cairo` [UTC+2], this corresponds to `2026-02-21 05:35:41`.)*

**Answer:** `2026-02-21 03:35:41`

---

### Task 3: Last Line of the Lure Message

> **Question:** What is the last line of the message content used to lure the victim into downloading the malicious application?

**Tools Required:** `wa-crypt-tools` (`wadecrypt`) or Python (`cryptography`, `zlib`), `sqlite3`

**Steps:**
1. Checking the live `data/data/com.whatsapp/databases/msgstore.db` reveals that the lure chat was deleted (only a `"Testt"` message remains).
2. However, an encrypted local backup exists at `data/media/0/WhatsApp/Databases/msgstore.db.crypt14` along with the device encryption key at `data/data/com.whatsapp/files/key`.
3. Decrypt the `.crypt14` backup using `wadecrypt` or Python:
   - **Using `wa-crypt-tools`:**
     ```bash
     wadecrypt data/data/com.whatsapp/files/key \
               data/media/0/WhatsApp/Databases/msgstore.db.crypt14 \
               decrypted_msgstore.db
     ```
   - **Using Python (`cryptography` + `zlib`):**
     ```python
     import zlib
     from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

     key = open("data/data/com.whatsapp/files/key", "rb").read()[126:]
     crypt = open("data/media/0/WhatsApp/Databases/msgstore.db.crypt14", "rb").read()

     iv = crypt[67:83]
     ct = crypt[194:]

     pt = Cipher(algorithms.AES(key), modes.GCM(iv)).decryptor().update(ct)
     open("decrypted_msgstore.db", "wb").write(zlib.decompress(pt))
     ```
4. Query the `message` table in `decrypted_msgstore.db`:
   ```sql
   SELECT _id, text_data FROM message WHERE text_data IS NOT NULL;
   ```
5. Message `_id = 4` contains the full phishing lure advertising a free 12-month bundle via `https://play-google.hrzn.run`. Its last line reads:
   ```text
   Spots are extremely limited – act fast before they're gone! – act fast before they're
   ```

**Answer:** `Spots are extremely limited – act fast before they're gone! – act fast before they're`

---

### Task 4: Last Reviewer on the Spoofed Google Play Page

> **Question:** The threat actor hosted the malicious application on a spoofed Google Play page. What is the account name of the last reviewer displayed on that page?

**Tools Required:** Web browser, text editor, or `grep` / Python

**Steps:**
1. Search Chrome's cache and offline archives for `play-google.hrzn.run`.
2. Locate the saved offline snapshot at:
   `data/data/com.android.chrome/cache/Offline Pages/archives/98ad5742-5c40-404f-a42e-e63f5fecfcbf.mhtml`
3. Inspect the `<div class="ratings-reviews">` section (or search for `class="reviewer"`):
   - `Michael` — February 2026
   - `Elena Smith` — December 2025
   - `Lara Croft` — March 2025

**Answer:** `Lara Croft`

---

### Task 5: Second-Stage Malware Download URL

> **Question:** What is the URL used by the downloader to download the second-stage malware?

**Tools Required:** `jadx` / `jadx-gui` (or `apktool`), **CyberChef** or Python (`base64`)

**Steps:**
1. Confirm the downloaded Stage 1 APK in `data/data/com.android.providers.downloads/databases/downloads.db`:
   - `https://play-google.hrzn.run/subhubpro.apk` saved to `/storage/emulated/0/Download/SubHubPro.apk`.
2. Decompile `data/media/0/Download/SubHubPro.apk` using `jadx-gui` (or inspect `classes.dex` and `resources.arsc`).
3. Analyze `com.service.subhubpro.MainActivity.onCreate()`:
   - It loads string resource `0x7f110039` from `resources.arsc`:
     ```text
     ==QGQ4AUQERHXEFDbowHa4wCRpxHRIBEJEhGR1wGN8xGSsBDRxwGK8hGOsQUGtkBM8ULG4UUTERHQxxCWowFZEVUE1gDKogF
     ```
   - It reverses the string (`StringBuilder.reverse()`), decodes it with `Base64.decode()`, and XORs each resulting byte with `0x7E`.
   - The decoded URL is passed to `DownloadManager.Request` and saved locally as `icon.png`.
4. Decode the URL with Python (or CyberChef: *Reverse* → *From Base64* → *XOR `7E`*):
   ```python
   import base64

   s = "==QGQ4AUQERHXEFDbowHa4wCRpxHRIBEJEhGR1wGN8xGSsBDRxwGK8hGOsQUGtkBM8ULG4UUTERHQxxCWowFZEVUE1gDKogF"
   raw = base64.b64decode(s[::-1])
   print(bytes(b ^ 0x7E for b in raw).decode())
   ```
   Output:
   ```text
   https://github.com/0xS1rx58/updater/releases/download/updater/icon.png
   ```

**Answer:** `https://github.com/0xS1rx58/updater/releases/download/updater/icon.png`

---

### Task 6: Package Name Executed by the Downloader

> **Question:** What is the package name of the application executed by the downloader?

**Tools Required:** `jadx` / `jadx-gui` or `apktool`

**Steps:**
1. In `SubHubPro.apk`, inspect `AndroidManifest.xml` (queries/references) and `MainActivity` (method `u`, which runs after `"Installation successful!"`).
2. Cross-reference with `data/system/packages.xml` and `data/app/`.
3. The downloader installs and launches the typosquatted package `com.andorid.systemui` (installed at `data/app/com.andorid.systemui-RSXPEFN4zkPOlAcSlbagmQ==/base.apk`).

**Answer:** `com.andorid.systemui`

---

### Task 7: Background Data Collection Class / Service

> **Question:** The malware uses a service to run in the background, silently collecting and exfiltrating data. What is the name of the class/service used to achieve this?

**Tools Required:** `jadx` / `jadx-gui` or `apktool`

**Steps:**
1. Decompile the second-stage APK: `data/app/com.andorid.systemui-RSXPEFN4zkPOlAcSlbagmQ==/base.apk`.
2. Inspect `AndroidManifest.xml`:
   ```xml
   <service
       android:label="Update"
       android:name="com.andorid.systemui.C1AccessibilityService"
       android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"
       android:enabled="true"
       android:exported="false">
       <intent-filter>
           <action android:name="android.accessibilityservice.AccessibilityService" />
       </intent-filter>
   </service>
   ```
3. `C1AccessibilityService` runs continuously in the background to abuse Accessibility permissions, receive C2 commands, capture clipboard/keylog/app data, and trigger overlays.

**Answer:** `C1AccessibilityService` *(full class name: `com.andorid.systemui.C1AccessibilityService`)*

---

### Task 8: Foreground Service Notification Title

> **Question:** The second-stage malware runs a foreground service to maintain persistence. What is the title of the notification displayed by this service?

**Tools Required:** `jadx` / `jadx-gui` or `strings` / Python DEX parser

**Steps:**
1. In the decompiled `com.andorid.systemui` (`base.apk`), search for `startForeground` and `NotificationChannel` / `Notification.Builder` calls.
2. In `C1AccessibilityService`, the malware creates a notification channel (`push_channel`) and calls `startForeground(...)` with a deceptive title disguised as an OS update: **`System Update`**.

**Answer:** `System Update`

---

### Task 9: Command and Control (C&C) Full Endpoint URL

> **Question:** What is the full endpoint URL used by the second-stage malware for Command and Control (C&C) communication?

**Tools Required:** **Wireshark** or `tshark`

**Steps:**
1. Open `capture.pcap` in Wireshark and apply the display filter `http.request`.
   - Or via `tshark`:
     ```bash
     tshark -r capture.pcap -Y "http.request" -T fields -e http.request.method -e http.host -e http.request.uri
     ```
2. Aside from benign OS connectivity checks (`clients3.google.com`, `connectivity-check.ubuntu.com`), all malware C2 traffic consists of `POST /api` requests sent via `okhttp/4.12.0` to host `107.189.13.21:8080`.

**Answer:** `http://107.189.13.21:8080/api`

---

### Task 10: Screenshot Command and Component

> **Question:** What command in the second-stage malware is responsible for capturing a screenshot of the victim's device, and which component does it use to achieve this?

**Tools Required:** `jadx` / `jadx-gui` (or `baksmali` / DEX disassembly)

**Steps:**
1. Inspect `AndroidManifest.xml` of `com.andorid.systemui` — note the declared activity `com.andorid.systemui.ScreenshotCaptureActivity` (which calls `createScreenCaptureIntent()`).
2. Decompile the C2 command dispatcher in `classes.dex` (`C1AccessibilityService`). The dispatcher parses numeric command strings (`"17"`, `"23"`, `"31"`, `"42"`, `"58"`, `"64"`, `"71"`, `"73"`, `"74"`, `"83"`, `"89"`, `"94"`, `"96"`, `"97"`, `"99"`, `"100"`) through a two-stage string switch.
3. Tracing the switch cases shows that command **`71`** (case `6`) constructs an `Intent` targeting **`ScreenshotCaptureActivity`** (`com.andorid.systemui.ScreenshotCaptureActivity`) and starts it to capture the screen.

**Answer:** `71, ScreenshotCaptureActivity`

---

### Task 11: Dynamic C2 Encryption Key

> **Question:** The second-stage malware generates a dynamic encryption key for C2 communication. Provide the encryption key.

**Tools Required:** **Wireshark** (Follow HTTP/TCP Stream) or `tshark`

**Steps:**
1. Filter `capture.pcap` for the first HTTP POST request to `107.189.13.21:8080/api` (TCP stream `56458 -> 8080`).
2. Follow the TCP stream to view the plaintext key exchange:
   ```json
   {
     "device_id": "c1282f3336d21ff5",
     "type": "init_key",
     "key": "3BJCjd8ZFBCK/umyWUD9NuWOJE34Uq/p6Lb2kumv37k\u003d\n"
   }
   ```
   The server replies:
   ```json
   {"key_source":"new","status":"key_accepted"}
   ```
3. Unescaping `\u003d` (`=`) and stripping the trailing newline gives the Base64-encoded 256-bit AES key.

**Answer:** `3BJCjd8ZFBCK/umyWUD9NuWOJE34Uq/p6Lb2kumv37k=`

---

### Task 12: Fake Urgent Bank Notification

> **Question:** The threat actor delivered a fake bank transaction notification to lure the victim into entering their credentials. What was the fake urgent notification that caused the victim to panic, leading to credential harvesting?

**Tools Required:** `jadx` (to identify cipher mode), **Wireshark** / `tshark`, Python (`cryptography`) or **CyberChef**

**Steps:**
1. Checking crypto references in `com.andorid.systemui`'s `classes.dex` reveals the cipher transformation **`AES/CTR/NoPadding`**.
2. Each encrypted HTTP body after `init_key` is Base64-encoded: the first **16 bytes** are the AES-CTR IV/nonce, and the remaining bytes are the ciphertext.
3. Extract and decrypt all C2 HTTP payloads from `capture.pcap` using Python:
   ```python
   import base64
   from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

   key = base64.b64decode("3BJCjd8ZFBCK/umyWUD9NuWOJE34Uq/p6Lb2kumv37k=")

   def decrypt_c2(b64_payload: str) -> str:
       raw = base64.b64decode(b64_payload)
       iv, ct = raw[:16], raw[16:]
       dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
       return (dec.update(ct) + dec.finalize()).decode("utf-8", errors="replace")
   ```
4. Decrypting the C2 response in stream `8080 -> 39172` reveals command `"73"` (push fake notification):
   ```json
   {
     "status": "ok",
     "commands_list": [
       {
         "command": "73",
         "params": {
           "title": "S1rBank Urgent Alert",
           "m": "Unauthorized transfer attempt: USD 2,000 from your account.",
           "priority": "high"
         },
         "added_at": 1771646012.3203313,
         "id": "cmd_1771646012_c1282f33"
       }
     ]
   }
   ```

**Answer:** `Unauthorized transfer attempt: USD 2,000 from your account.`

---

### Task 13: Harvested Credentials

> **Question:** Identify the credentials that the threat actor was able to harvest. (`username:password`)

**Tools Required:** **Wireshark** / `tshark`, Python (`cryptography`)

**Steps:**
1. Continue reviewing the decrypted C2 streams from Task 12 in chronological order:
   - `8080 -> 34244`: C2 issues command `"74"` (open phishing overlay).
   - `34256 -> 8080`: Device confirms `{"msg": "login screen opened", "s": "1"}` (`type: "174"`).
   - `45144 -> 8080`: Device exfiltrates the victim's entered credentials (`type: "174"`):
     ```json
     {
       "device_id": "c1282f3336d21ff5",
       "data": {
         "type": "Credentials",
         "Username": "Ali209714",
         "Password": "Ali_3691Pass5"
       },
       "type": "174",
       "timestamp": 1771646180143
     }
     ```

**Answer:** `Ali209714:Ali_3691Pass5`

---

### Task 14: Deceptive Banking Login Portal Slogan

> **Question:** What is the slogan text of the deceptive banking login portal presented to the user by the malware to steal credentials?

**Tools Required:** `apktool` or `jadx` / `jadx-gui`

**Steps:**
1. Decode resources of `com.andorid.systemui` (`base.apk`) using `apktool d base.apk` or browse `Resources` in `jadx-gui`.
2. Locate the layout XML associated with `LoginActivity` (`activity_login` — compiled as `res/1b.xml` inside the APK).
3. Inspect the `TextView` strings inside `res/1b.xml`:
   - Bank name: `S1rBank`
   - Slogan: **`Next Generation Banking`**
   - Subtitle: `Secure access to your digital vault`
   - Prompt fields: `Welcome Back`, `Username / ID`, `Enter your password`, `Sign in`

**Answer:** `Next Generation Banking`

---

### Task 15: MITRE ATT&CK Subtechnique ID

> **Question:** What is the MITRE ID of the subtechnique used to harvest credentials?

**Tools Required:** [MITRE ATT&CK for Mobile Knowledge Base](https://attack.mitre.org/techniques/T1417/002/)

**Steps:**
1. Map the observed behavior — presenting a deceptive fake login GUI (`LoginActivity`) over the victim's screen to trick them into entering banking credentials — to **MITRE ATT&CK for Mobile**:
   - **Tactic:** Credential Access / Collection
   - **Technique:** `T1417` — Input Capture
   - **Sub-technique:** `T1417.002` — **GUI Input Capture**

**Answer:** `T1417.002`

---

## Summary of Answers

| Task | Answer |
| :--- | :--- |
| **1** | `+201552869660` |
| **2** | `2026-02-21 03:35:41` |
| **3** | `Spots are extremely limited – act fast before they're gone! – act fast before they're` |
| **4** | `Lara Croft` |
| **5** | `https://github.com/0xS1rx58/updater/releases/download/updater/icon.png` |
| **6** | `com.andorid.systemui` |
| **7** | `C1AccessibilityService` |
| **8** | `System Update` |
| **9** | `http://107.189.13.21:8080/api` |
| **10** | `71, ScreenshotCaptureActivity` |
| **11** | `3BJCjd8ZFBCK/umyWUD9NuWOJE34Uq/p6Lb2kumv37k=` |
| **12** | `Unauthorized transfer attempt: USD 2,000 from your account.` |
| **13** | `Ali209714:Ali_3691Pass5` |
| **14** | `Next Generation Banking` |
| **15** | `T1417.002` |
