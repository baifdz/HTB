# Stonks — DFIR Investigation Writeup

## Case Overview

A major real estate and development corporation is under investigation for large-scale financial fraud. The company allegedly inflated revenues and concealed massive debt in order to secure bank loans and push through a stock exchange listing. Public reports painted a picture of strong growth, but investigators suspect the original internal financial statements reflecting the company's real losses were deleted from a seized corporate server in an attempt to cover up the fraud.

This investigation involves analyzing **Windows Event Logs**, **Windows Data Deduplication** configuration and scheduled tasks, **NTFS `$MFT` records** (including `$STANDARD_INFORMATION` and `$REPARSE_POINT` attributes), and manually reconstructing a deleted deduplicated `.docx` file from the **Chunk Store** container (`.ccc`).

### Evidence Provided

| File | Description |
| :--- | :--- |
| `Stonks.zip` | Password-protected archive (`hacktheblue`, 166 MB) containing `evidence.ad1` |

---

## Master Toolset Summary

| Category | Recommended Tools |
| :--- | :--- |
| **Archive Extraction** | `unzip` (`unzip -P 'hacktheblue' Stonks.zip`) or **7-Zip** |
| **Forensic Image Mounting / Extraction** | [**FTK Imager**](https://www.exterro.com/digital-forensics-software/ftk-imager) or [**AD1-tools**](https://github.com/al3ks1s/AD1-tools.git) |
| **Windows Event Log Analysis** | **Windows Event Viewer**, `EvtxECmd` + **Timeline Explorer** |
| **XML & Scheduled Task Inspection** | Any text editor (VS Code, Notepad++) |
| **NTFS `$MFT` Analysis** | [**MFTExplorer.exe**](https://ericzimmerman.github.io/) (Eric Zimmerman Tools) |
| **Hex Conversion & Editing** | [**HxD**](https://mh-nexus.de/en/downloads.php?product=HxD20), [**Decimal to Hex Converter**](https://www.binaryhexconverter.com/decimal-to-hex-converter) / Calculator |
| **File Hashing** | PowerShell (`Get-FileHash`) or `sha256sum` |
| **DOCX Metadata & Content Inspection** | Microsoft Word / LibreOffice Writer, `unzip` / 7-Zip + text editor |

---

## Initial Triage & Preparation

**Tools Required:** `unzip`, **FTK Imager** (or **AD1-tools**)

1. Extract the challenge archive:
   ```bash
   unzip -P 'hacktheblue' Stonks.zip
   ```
2. Open `evidence.ad1` in **FTK Imager** (or extract its contents with **AD1-tools**) to access the system logs, scheduled tasks, Volume `D:` deduplication Chunk Store, and `$MFT`.

---

## Task-by-Task Walkthrough

---

### Task 1: First Installation of Windows Data Deduplication

> **Question:** When was the Windows Data Deduplication feature first installed on the system?

**Tools Required:** **FTK Imager** / **AD1-tools**, **Windows Event Viewer** (or `EvtxECmd` + **Timeline Explorer**)

**Steps:**
1. Extract and open the System event log:
   ```text
   evidence.ad1\[root]\C\Windows\System32\winevt\logs\System.evtx
   ```
2. Filter for **Event ID `7045`** (*A service was installed in the system*) to identify when the Windows Data Deduplication service was first installed.
3. Note the timestamp of the Data Deduplication service installation event.

**Answer:** `2025-09-18 09:56:40`

---

### Task 2: Disk Space Saved After First Optimization Job

> **Question:** How many bytes of disk space were saved after the first optimization job was completed by Data Deduplication?

**Tools Required:** **Windows Event Viewer** (or `EvtxECmd` + **Timeline Explorer**)

**Steps:**
1. Extract and open the Data Deduplication Operational log:
   ```text
   evidence.ad1\[root]\C\Windows\System32\winevt\logs\Microsoft-Windows-Deduplication%4Operational.evtx
   ```
2. Filter for **Event ID `6153`** (*Optimization job completed*) and locate the first completed optimization job (September 18, 2025).
3. Inspect the event details to read the total bytes saved after optimization.

**Answer:** `6805707`

---

### Task 3: Most Recent Re-Enablement of Data Deduplication on Volume D:

> **Question:** When was Data Deduplication most recently re-enabled on volume D:?

**Tools Required:** **FTK Imager** / **AD1-tools**, Text Editor

**Steps:**
1. Navigate to the Data Deduplication configuration XML file inside Volume `D:`'s `System Volume Information`:
   ```text
   evidence.ad1\[root]\System Volume Information\Dedup\Chunk Store\Settings\dedupConfig01.xml
   ```
2. Open `dedupConfig01.xml` in a text editor and check the timestamp indicating when Data Deduplication was most recently enabled/re-enabled on the volume.

**Answer:** `2025-09-20 03:34:35`

---

### Task 4: Excluded File Extensions

> **Question:** List all file extensions that are not optimized by Data Deduplication in alphabetical order.

**Tools Required:** Text Editor

**Steps:**
1. In the same configuration file (`dedupConfig01.xml`), locate the list of excluded file extensions that Data Deduplication skips during optimization.
2. Sort the extensions in alphabetical order.

**Answer:** `avi, bak, edb, iso, jrs, mp4, tif`

---

### Task 5: Total Optimized Files

> **Question:** How many files have been optimized by Data Deduplication?

**Tools Required:** **Windows Event Viewer** (or `EvtxECmd` + **Timeline Explorer**)

**Steps:**
1. Open `Microsoft-Windows-Deduplication%4Operational.evtx`.
2. Filter for **Event ID `6153`** and inspect the most recent optimization job completion entry at `2025-09-20 02:45:05`.
3. Read the reported count of optimized files.

**Answer:** `168`

---

### Task 6: Next Scheduled Throughput Optimization Job

> **Question:** When is the next Throughput Optimisation job scheduled to run?

**Tools Required:** **FTK Imager** / **AD1-tools**, Text Editor

**Steps:**
1. Extract and inspect the Windows Scheduled Task XML file:
   ```text
   evidence.ad1\[root]\C\Windows\System32\Tasks\Microsoft\Windows\Deduplication\ThroughputOptimization
   ```
2. Review the trigger configuration parameters:
   - **StartBoundary:** `2025-09-20 06:50:00` *(Saturday)*
   - **DaysOfWeek:** `Thursday`
   - **WeeksInterval:** `1`
3. Since `StartBoundary` defines the earliest date/time the trigger becomes active (`2025-09-20`, Saturday), the Task Scheduler calculates the first `Thursday` on or after that date—which is **September 25, 2025** at **06:50:00**.

**Answer:** `2025-09-25 06:50:00`

---

### Task 7: Recently Deleted Financial Report Filename

> **Question:** What is the name of the financial report that was recently deleted in an attempt to cover up criminal activity?

**Tools Required:** **FTK Imager** / **AD1-tools**, **MFTExplorer.exe**

**Steps:**
1. Extract `$MFT` from Volume `D:` (`evidence.ad1\[root]\$MFT`).
2. Load `$MFT` into **MFTExplorer.exe**.
3. Browse the directory tree to `\Finance\Reports\Annual\2024\` and locate the deleted Word document:
   ```text
   \Finance\Reports\Annual\2024\Internal Consolidated Financial Statements 2024.docx
   ```

**Answer:** `Internal Consolidated Financial Statements 2024.docx`

---

### Task 8: MFT Entry Number of the Deleted Report

> **Question:** What is the MFT entry number of that report file?

**Tools Required:** **MFTExplorer.exe**

**Steps:**
1. Select `Internal Consolidated Financial Statements 2024.docx` inside **MFTExplorer.exe**.
2. Read the **Entry Number** in the Overview panel (`46`, or `0x2E`).

**Answer:** `46`

---

### Task 9: `FILE_ATTRIBUTE` Flags on the Report File

> **Question:** List all the `FILE_ATTRIBUTE` flags that are set on the report file. Submit answer in ascending order based on the hex value of each flag.

**Tools Required:** **MFTExplorer.exe**

**Steps:**
1. With `Internal Consolidated Financial Statements 2024.docx` selected in **MFTExplorer.exe**, inspect the `$STANDARD_INFORMATION` (`$SI`) attribute in the right-hand **Details** panel.
2. Identify all set `FILE_ATTRIBUTE` flags and map them to their hexadecimal values:
   - `FILE_ATTRIBUTE_ARCHIVE` = `0x20`
   - `FILE_ATTRIBUTE_SPARSE_FILE` = `0x200`
   - `FILE_ATTRIBUTE_REPARSE_POINT` = `0x400`
3. Sort them in ascending order by hex value (`0x20` < `0x200` < `0x400`).

**Answer:** `FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_REPARSE_POINT`

---

### Task 10: `$REPARSE_POINT` Attribute Offset in `$MFT`

> **Question:** At what offset in the `$MFT` file does the `$REPARSE_POINT` attribute of the report begin? (Answer as an 8-digit hexadecimal offset, prefixed with `0x`)

**Tools Required:** **MFTExplorer.exe**, **HxD**, Decimal-to-Hex Converter / Calculator

**Steps:**
1. **Calculate the base offset of MFT record 46:**
   Each standard NTFS MFT record is `1,024` bytes (`0x400`).
   ```text
   46 × 1024 = 47,104 (decimal) = 0x0000B800 (hex)
   ```
2. **Find the relative offset of `$REPARSE_POINT` inside the record:**
   In the **MFTExplorer** hex view (or **HxD**), locate the NTFS `$REPARSE_POINT` attribute type header signature `C0 00 00 00`, which starts at relative offset `0x000001B0`.
3. **Compute the absolute offset in `$MFT`:**
   ```text
   0x0000B800 + 0x000001B0 = 0x0000B9B0
   ```

**Answer:** `0x0000b9b0`

---

### Task 11: Number of Deduplicated Chunks

> **Question:** After the report was optimized by Data Deduplication, into how many chunks was its data divided?

**Tools Required:** **MFTExplorer.exe**, **HxD**

**Steps:**
1. Inspect the file size (`90,593` bytes / ~89 KB) and the `$REPARSE_POINT` payload (length `0x7C` bytes) of `Internal Consolidated Financial Statements 2024.docx`.
2. Parsing the inner Windows Data Deduplication stream map metadata after the reparse headers shows that the file is split into **2** variable-size chunks stored inside the Chunk Store.

**Answer:** `2`

---

### Task 12: Length of the First Deduplicated Chunk

> **Question:** What is the data length in bytes of the first deduplicated chunk belonging to the report file under investigation?

**Tools Required:** **HxD**, Decimal-to-Hex Converter / Calculator

**Steps:**
1. Locate the Data Deduplication stream container file (`00000001.00000001.ccc`) in the Chunk Store and inspect the chunk metadata header for the deleted report.
2. Read the little-endian length field for Chunk 1:
   - **Hex (little-endian):** `A7 EE 00 00` → `0x0000EEA7`
   - **Decimal:** `61,095` bytes
3. Verify against the total logical file size (`90,593` bytes):
   - **Chunk 1:** `61,095` bytes (`0xEEA7`)
   - **Chunk 2:** `90,593 - 61,095 = 29,498` bytes (`0x733A`)

**Answer:** `61095`

---

### Task 13: Recovering the File & Computing Its SHA-256 Hash

> **Question:** After recovering the file, provide the SHA-256 hash of the recovered financial report.

**Tools Required:** **HxD**, PowerShell (`Get-FileHash`)

**Steps:**

#### Step 1: Extract Chunk 1
1. Open the deduplicated container file (`00000001.00000001.ccc`) in **HxD**.
2. Press `Ctrl + G` (*Go to*) and jump to hex offset **`6CE78`**.
3. Press `Ctrl + E` (*Select block*), ensure **Hex** is selected for **Length**, enter **`EEA7`** (`61,095` bytes), and click **OK**.
4. Copy the selected block (`Ctrl + C`).
5. Create a new empty file in **HxD** (`Ctrl + N`) and paste the bytes (`Ctrl + V`).

#### Step 2: Extract and Append Chunk 2
1. Switch back to the `.ccc` container tab in **HxD**.
2. Press `Ctrl + G` and jump to hex offset **`7BD78`**.
3. Press `Ctrl + E`, enter hex length **`733A`** (`29,498` bytes), and click **OK**.
4. Copy the selected block (`Ctrl + C`).
5. Switch back to the new file tab, place the cursor at the very end of the file (immediately after the last byte of Chunk 1), and paste (`Ctrl + V`).

#### Step 3: Save and Hash the Reconstructed Report
1. Verify the reconstructed file size is exactly **`90,593` bytes**.
2. Go to **File → Save As** and save it as:
   ```text
   Internal Consolidated Financial Statements 2024.docx
   ```
3. Calculate the SHA-256 hash in PowerShell:
   ```powershell
   Get-FileHash "Internal Consolidated Financial Statements 2024.docx" -Algorithm SHA256
   ```

**Answer:** `e51e773e5404f29cc2816cff3fbdcc8b2c28f9e8040a6e7fe926b21336b66513`

---

### Task 14: Author of the Financial Report

> **Question:** The person who drafted this report must also be held legally accountable. What is their Full name?

**Tools Required:** Microsoft Word (or `unzip` / 7-Zip + Text Editor)

**Steps:**
Because `.docx` files are ZIP archives containing XML metadata, you can extract the author either via Word's Document Properties or manually:
1. Copy and rename the recovered file from `.docx` to `.zip` (e.g., `report.zip`).
2. Open/extract the archive and navigate to the `docProps/` folder.
3. Open `core.xml` in a text editor and inspect the `<dc:creator>` XML element:
   ```xml
   <dc:creator>Elaine Chua</dc:creator>
   ```

**Answer:** `Elaine Chua`

---

### Task 15: Profit Overstatement Calculation

> **Question:** How much was the profit for the year overstated in the audited report compared to the actual one?

**Tools Required:** Microsoft Word / LibreOffice Writer (or XML text viewer), Calculator

**Steps:**
1. Open both the public/audited financial report and the recovered `Internal Consolidated Financial Statements 2024.docx`.
2. Compare the reported Net Profit/Loss figures for 2024:
   - **Audited Report Net Profit:** `2,672,196`
   - **Actual Internal Net Loss:** `-1,647,555`
3. Calculate the total overstatement:
   ```text
   2,672,196 - (-1,647,555) = 4,319,751
   ```

**Answer:** `4319751`

---

## Summary of Answers

| Task | Answer |
| :--- | :--- |
| **1** | `2025-09-18 09:56:40` |
| **2** | `6805707` |
| **3** | `2025-09-20 03:34:35` |
| **4** | `avi, bak, edb, iso, jrs, mp4, tif` |
| **5** | `168` |
| **6** | `2025-09-25 06:50:00` |
| **7** | `Internal Consolidated Financial Statements 2024.docx` |
| **8** | `46` |
| **9** | `FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_REPARSE_POINT` |
| **10** | `0x0000b9b0` |
| **11** | `2` |
| **12** | `61095` |
| **13** | `e51e773e5404f29cc2816cff3fbdcc8b2c28f9e8040a6e7fe926b21336b66513` |
| **14** | `Elaine Chua` |
| **15** | `4319751` |
