# Windows MFT Forensics — Sherlock Writeup

## Overview & Required Tools

To solve this Sherlock, you only need an **MFT (Master File Table) parser/viewer** and a **hex editor** (along with knowing how to export and filter parsed MFT records):

| Purpose | Recommended Tools |
| :--- | :--- |
| **MFT Parsing & Exporting** | `MFTECmd` (Eric Zimmerman Tools) or **MFT Explorer** |
| **CSV Filtering & Timeline Analysis** | **Timeline Explorer**, Excel, or Python / `grep` |
| **Hex Offset & Resident File Inspection** | **HxD**, **010 Editor**, or **MFT Explorer** |

> **Quick Prep (using `MFTECmd`):**
> ```powershell
> MFTECmd.exe -f "$MFT" --csv . --csvf mft_output.csv
> ```
> Open `mft_output.csv` in **Timeline Explorer** (or inspect `$MFT` directly in **MFT Explorer**).

---

## Task 1: Initially Downloaded ZIP File

> **Question:** Simon Stark was targeted by attackers on February 13. He downloaded a ZIP file from a link received in an email. What was the name of the ZIP file he downloaded from the link?

**Tools Required:** `MFTECmd` + **Timeline Explorer** (or **MFT Explorer**)

**Steps:**
1. Search the parsed `$MFT` for the user's Windows Downloads directory:
   ```text
   C:\Users\simon.stark\Downloads
   ```
2. Filter for `.zip` files inside this directory. Only two ZIP files are present:
   - `Stage-20240213T093324Z-001.zip`
   - `KAPE.zip` *(forensic triage tool)*
3. `Stage-20240213T093324Z-001.zip` matches the February 13 (`20240213`) download date.

**Answer:** `Stage-20240213T093324Z-001.zip`

---

## Task 2: Host URL from Zone.Identifier

> **Question:** Examine the Zone Identifier contents for the initially downloaded ZIP file. This field reveals the HostUrl from where the file was downloaded, serving as a valuable Indicator of Compromise (IOC) in our investigation/analysis. What is the full Host URL from where this ZIP file was downloaded?

**Tools Required:** `MFTECmd` + **Timeline Explorer** (or **MFT Explorer**)

**Steps:**
1. Inspect the `Zone.Identifier` Alternate Data Stream (ADS) associated with `Stage-20240213T093324Z-001.zip` (shown in the `ZoneIdContents` column of `MFTECmd` output or under the file's `$DATA` streams in **MFT Explorer**).
2. Extract the full `HostUrl` field indicating where the archive was downloaded from.

**Answer:**
```text
https://storage.googleapis.com/drive-bulk-export-anonymous/20240213T093324.039Z/4133399871716478688/a40aecd0-1cf3-4f88-b55a-e188d5c1c04f/1/c277a8b4-afa9-4d34-b8ca-e1eb5e5f983c?authuser
```

---

## Task 3: Full Path of the Malicious Stager File

> **Question:** What is the full path and name of the malicious file that executed malicious code and connected to a C2 server?

**Tools Required:** **Timeline Explorer** (or **MFT Explorer**)

**Steps:**
1. Filter the MFT entries under `C:\Users\simon.stark\Downloads\Stage-20240213T093324Z-001` by common Windows executable/script extensions—such as `.ps1` (PowerShell) and `.bat` (Command Prompt batch scripts, which run natively across virtually all Windows versions without requiring extra updates or tooling).
2. Locate the batch script inside the extracted `Stage` folder hierarchy.

**Answer:**
```text
C:\Users\simon.stark\Downloads\Stage-20240213T093324Z-001\Stage\invoice\invoices\invoice.bat
```

---

## Task 4: `$Created0x30` Timestamp of the Stager File

> **Question:** Analyze the `$Created0x30` timestamp for the previously identified file. When was this file created on disk?

**Tools Required:** `MFTECmd` + **Timeline Explorer** (or **MFT Explorer**)

**Steps:**
1. Locate the MFT entry for `invoice.bat`.
2. Inspect the `$FILE_NAME` (`0x30`) attribute creation timestamp—displayed in the `Created0x30` column in **Timeline Explorer** (or under the `0x30` attribute in **MFT Explorer**).

**Answer:** `2024-02-13 16:38:39`

---

## Task 5: Hex Offset of the Stager MFT Record

> **Question:** Finding the hex offset of an MFT record is beneficial in many investigative scenarios. Find the hex offset of the stager file from Question 3.

**Tools Required:** **Timeline Explorer** / **MFT Explorer**, Calculator (Decimal-to-Hex), or **HxD**

**Steps:**
You can determine the hexadecimal offset of `invoice.bat`'s MFT record in any of the following ways:
1. **Calculate from Entry Number:** Find the `EntryNumber` of `invoice.bat` (`23436`), multiply it by `1024` (the fixed size in bytes of each MFT record) to get the decimal offset (`23,998,464`), and convert that value to hexadecimal (`0x16E3000`).
2. **Direct Lookup:** Read the `Offset` parameter directly for `C:\Users\simon.stark\Downloads\Stage-20240213T093324Z-001\Stage\invoice\invoices\invoice.bat` in **MFT Explorer**.
3. **Hex Search:** Search for the `invoice.bat` filename inside `$MFT` using a hex editor (e.g., **HxD**) and locate the start of its `FILE0` record header.

**Answer:** `16E3000`

---

## Task 6: Resident File Contents — C2 IP and Port

> **Question:** Each MFT record is 1024 bytes in size. If a file on disk has a smaller size than 1024 bytes, it can be stored directly in the MFT file itself. These are called MFT Resident files. Find the contents of the malicious stager identified in Question 3 and answer with the C2 IP and port.

**Tools Required:** **HxD** / **010 Editor** (or **MFT Explorer**)

**Steps:**
1. Open the raw `$MFT` file in a hex editor (**HxD** / **010 Editor**) and jump directly to offset `0x16E3000` (or inspect the resident `$DATA` [`0x80`] attribute for `invoice.bat` in **MFT Explorer**).
2. Because `invoice.bat` is smaller than 1,024 bytes, its full contents are stored directly inside the MFT entry as a resident file.
3. Read the embedded script contents to extract the C2 IP address and port.

**Answer:** `43.204.110.203:6666`

---

## Summary of Answers

| Task | Answer |
| :--- | :--- |
| **1** | `Stage-20240213T093324Z-001.zip` |
| **2** | `https://storage.googleapis.com/drive-bulk-export-anonymous/20240213T093324.039Z/4133399871716478688/a40aecd0-1cf3-4f88-b55a-e188d5c1c04f/1/c277a8b4-afa9-4d34-b8ca-e1eb5e5f983c?authuser` |
| **3** | `C:\Users\simon.stark\Downloads\Stage-20240213T093324Z-001\Stage\invoice\invoices\invoice.bat` |
| **4** | `2024-02-13 16:38:39` |
| **5** | `16E3000` |
| **6** | `43.204.110.203:6666` |
