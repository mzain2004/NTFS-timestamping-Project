# Case findings: EVIDENCE_USB (fictional case DF-CY334-2026-01)

**Examiners:** M. Zain, Ahmad Murtaza, Abdullah Bashir. **Times:** Pakistan Standard Time (UTC+05:00).

## Background

Mr. X is accused of copying `Q4_Salary_Sheet.xlsx` and several design documents onto a USB drive on
15 December 2026, shortly before resigning. He claims IT placed the files on the drive months earlier.

## Evidence

`EVIDENCE_USB.img`, 48 MiB raw NTFS volume, label `EVIDENCE_USB`. Hashes are recorded in
`evidence/EVIDENCE_USB.img.hashes.txt` and were verified before analysis. `$MFT` and `$UsnJrnl:$J`
were exported and analysed with `tsdetect` 1.0.0; MFTECmd-style CSVs are in `evidence/mftecmd_format/`.

## Answers to the investigation questions

**1. Were timestamps manipulated?** Yes. 20 of 58 user files are *Timestomped*. Each claims a creation
time in August-October 2025, but the USN journal records the creation of the same MFT entry on
15 December 2026 (check C4). For 15 of them the journal also shows a later session that changed only
timestamps (C3), and for 14 of them `$SI` is older than `$FN` (C1) or has zero sub-seconds (C2).

**2. When did the files actually arrive?** Between 18:02:00 and 18:16:43 PKT on 15 December 2026,
recovered from the journal `FileCreate` records. The timestamps were then changed between about 18:41
and 19:01 PKT the same evening.

**3. Does the evidence support Mr. X's claim?** No. The MFT entries of these files were allocated
after every other file on the drive (entries 113-132), and the volume itself was only formatted on
30 November 2026, months after the claimed 2025 dates. No file on the drive shows activity by IT.

## Key exhibit: `Finance\Q4_Salary_Sheet.xlsx` (MFT entry 113)

| | `$STANDARD_INFORMATION` | `$FILE_NAME` |
|---|---|---|
| Created | 2025-09-03 10:12:44.6086088 | 2025-09-03 10:12:44.6086088 |
| Modified | 2025-09-03 10:12:44.6086088 | 2025-09-03 10:12:44.6086088 |

Both attribute sets were forged (consistent with SetMACE), so MFTECmd's `SI<FN` and `uSecZeros` are
both false and the file looks clean in a quick review. The journal, however, records
`FileCreate|DataExtend|BasicInfoChange|Close` for entry 113 at **2026-12-15 18:02:00.4474125**,
468 days after the claimed creation, and the entry was allocated after files created on
10 December 2026 (C5).

## Benign activity correctly cleared

* 4 copied files and 4 extracted files have old Modified times, and 5 of them have zero sub-seconds.
  MFTECmd's `uSecZeros` flags those 5, but the journal shows the times were set while each file was
  being written, so the combined detector clears them.
* `Finance\Budget_Notes.docx` claims a creation time 6 days before its MFT entry was created. The
  journal shows the original file was deleted and a temporary file renamed to the same name within
  2 seconds (an application safe-save), so the old creation time came from filename tunnelling.
* `Documents\policy_acknowledgement.pdf` is *Suspicious* only: a timestamps/attributes-only change on
  12 December (an `attrib +r`), with no other indicator.

## Opinion

The timestamps of the 20 files were deliberately altered on the evening of 15 December 2026 to make
them appear to have been on the drive since 2025. The examination does not support Mr. X's account.
(Fictional case built for the CY334 project.)
