# Methodology

This document explains how the evidence volume was built, what each forging method is assumed to
change, and how the detector and evaluation work. It follows the phases of the proposal: preparation,
evidence creation, acquisition, extraction, analysis, tool development, evaluation and reporting.

## 1. Evidence creation on Linux

The proposal's Windows lab (a VHD in Disk Management, real forging tools, FTK Imager) needs a Windows
machine. To make the project reproducible and demonstrable anywhere, the same scenario is also built
on Linux with the `ntfs-3g` tools:

1. **Format.** `mkntfs -Q -L EVIDENCE_USB -c 4096` on a 48 MiB raw image. This is a genuine NTFS 3.1
   volume that Windows, FTK Imager, Autopsy and MFTECmd can open.
2. **Replay.** The image is mounted with `ntfs-3g` and every directory creation, file creation,
   edit, copy, extraction, move, delete and safe-save of `lab/scenario.py` is performed in true
   chronological order. MFT entry numbers are therefore allocated in the same order as on a real
   drive, which check C5 relies on. A deleted file's entry is re-used by a later file (sequence
   number 2), as happens on Windows.
3. **Timestamps.** `ntfs-3g` stamps files with the build machine's clock, so after unmounting, the
   builder rewrites the four `$STANDARD_INFORMATION` and four `$FILE_NAME` timestamps of every record
   directly in the raw MFT, applying and re-applying the update-sequence fixups exactly as NTFS does.
   The values are those Windows (and each forging tool) would have left, with random 100 ns
   sub-second parts for normal activity.
4. **USN journal.** `ntfs-3g` does not keep a USN journal, so the builder writes `$UsnJrnl:$J` as a
   stream of `USN_RECORD_V2` records for the same actions, with the real MFT entry and sequence
   numbers of each file and its parent folder. Reason flags accumulate within a handle session and end
   with `Close`, as on Windows.
5. **Acquisition.** The image is hashed (MD5, SHA-1, SHA-256), and `$MFT` and `$J` are exported to
   `evidence/extracted/`. All analysis is done on these copies or on a decompressed copy of the image;
   the tests never touch the original.

The build is deterministic apart from the volume serial number and the acquisition time (the random
generator is seeded with 334), so `sudo python3 -m lab.build_evidence` reproduces the same scenario.

## 2. Modelled Windows behaviour

| Action | `$SI` after the action | `$FN` after the action | USN journal records |
|---|---|---|---|
| New file | B = M = C = A = now | B = M = C = A = now | `FileCreate`, `+DataExtend`, `+Close` |
| Edit | M, C, A = now | unchanged | `DataOverwrite`, `+DataExtend`, `+Close` |
| Copy from another drive | B = now, M = source M (kept by `CopyFile`) | all = now | `FileCreate`, `+DataExtend`, `+BasicInfoChange`, `+Close` (one session) |
| ZIP extraction | as copy; M has 2-second DOS precision, so `.0000000` | all = now | as copy |
| `attrib +r` | C = now | unchanged | `BasicInfoChange`, `+Close` |
| Move / rename on the same volume | C = now | refreshed from `$SI` (B, M, A copied; C = now) | `RenameOldName`, `RenameNewName`, `+Close` |
| Application safe-save | new entry; B tunnelled from the deleted original | refreshed from `$SI` on the rename | temp `FileCreate…`; original `FileDelete`; temp `RenameOldName` / `RenameNewName` |
| **M1** PowerShell | B, M, A = forged (whole seconds); C = now | unchanged | `BasicInfoChange`, `+Close` |
| **M2** BulkFileChanger | B, M, A = forged (whole seconds); C = now | unchanged | `BasicInfoChange`, `+Close` |
| **M3** nTimestomp | B, M, C, A = forged with chosen sub-seconds | unchanged | `BasicInfoChange`, `+Close` |
| **M4** SetMACE | all four = forged, chosen sub-seconds | all four = forged | none (raw volume write, no API call) |

Points to verify in the Windows lab (Week 2 of the timeline): whether SetMACE leaves any journal
record on Windows 10/11, the exact `$FN` refresh on a move, and the sub-second behaviour of
BulkFileChanger.

## 3. Scenario and ground truth

* 10 directories, created on 30 November 2026 (volume formatted at 10:15 PKT).
* **28 normal files** created during office hours on 1-14 December 2026; about a third edited later;
  one moved to another folder.
* **10 edge cases:** 3 copies from another drive and 1 from a FAT32 camera card (zero sub-seconds),
  3 files extracted from a ZIP archive and 1 portable application, one application safe-save that
  triggers NTFS filename tunnelling, and one `attrib +r`.
* **20 forged files** copied from the company laptop on 15 December 2026 between 18:02 and 18:17 PKT,
  then backdated to August-October 2025 between 18:41 and 19:01 PKT: 5 each by M1-M4, including
  `Finance\Q4_Salary_Sheet.xlsx` (M4). One M1, one M2 and one M3 file were moved after forging.

`evidence/ground_truth.csv` lists each file's group, method, MFT entry, true creation time and
claimed time. `evidence/actions_log.csv` lists every action with PKT and UTC times.

## 4. Detector

`tsdetect` parses the `$MFT` (fixups, `$SI`, every `$FN`, `$DATA` runs) and the journal (V2 and V3
records), groups journal records into per-file sessions ending in `Close`, and runs checks C1-C5
described in the README. Each check that fires is either counted, or marked *explained* when the
journal shows a benign cause:

* **Copy / extraction:** the creation session itself contains `BasicInfoChange`, meaning times were
  set while the file was being written. An old Modified time and a zero-sub-second Modified time are
  then expected.
* **Filename tunnelling:** a file of the same name was deleted or renamed away in the same folder up
  to 15 seconds before this file received the name. Windows then copies the old creation time to the
  new file, which otherwise looks exactly like backdating (Oh et al. 2024 discuss this case).

The baseline reproduces MFTECmd's `SI<FN` (`$SI` Born < `$FN` Born) and `uSecZeros` (zero
sub-seconds in `$SI` Born or Modified) columns.

## 5. Evaluation

For each detector the tool counts, against the ground truth: detection rate per method (a file is
detected only if judged *Timestomped*), false positives among normal files and among edge cases,
precision, recall, F1, and benign files marked *Suspicious*. For forged files it also checks whether
the recovered creation time is within 2 seconds of the true time.

Four detectors are compared on the same volume: the MFTECmd flags, the combined detector with the
full journal, the combined detector with a journal that has rolled over (records before 18:30 PKT on
15 December lost, `UsnJrnl_J_partial.bin`), and MFT-only mode.
