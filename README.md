# Detecting Timestomping on NTFS

**$MFT indicators versus USN journal correlation for timestamp-forgery detection**

Digital Forensics (CY334) Lab semester project, Air University Multan, Fall 2026, BS(CYS) V.
Team: **M. Zain, Ahmad Murtaza, Abdullah Bashir**. Instructor: Mr. Naveed Naeem Abbas.

Timestomping (MITRE ATT&CK [T1070.006](https://attack.mitre.org/techniques/T1070/006/)) means changing a
file's timestamps so that evidence looks older, newer or unrelated to an incident. This project builds
`tsdetect`, a dependency-free Python tool that parses the NTFS Master File Table and the USN change
journal, runs five detection checks, recovers the true creation time of forged files, and measures how
much journal correlation adds over the quick `SI<FN` / `uSecZeros` flags of Eric Zimmerman's MFTECmd.

The approach follows Oh, Lee and Hwang, *Forensic Detection of Timestamp Manipulation for Digital
Forensic Investigation*, IEEE Access 12 (2024) 72544-72565, which showed that journal-based detection is
the most effective approach, provided normal events such as copies and application safe-saves are not
mislabelled.

---

## Results on the test volume

The repository ships a 48 MiB NTFS evidence volume (`EVIDENCE_USB`) with 58 user files whose history
is fully known: 28 normal files, 10 benign edge cases (copies, ZIP extraction, a portable app, an
application safe-save that triggers filename tunnelling, an attribute change) and 20 files backdated
by four forging methods (5 each).

| Detector | M1 PowerShell | M2 BulkFileChanger | M3 nTimestomp | M4 SetMACE | False positives (normal) | False positives (edge cases) | Recall | Precision |
|---|---|---|---|---|---|---|---|---|
| MFTECmd flags (baseline: C1 + C2) | 5/5 | 5/5 | 4/5 | **0/5** | 0/28 | **5/10** | 70% | 74% |
| **Combined C1-C5 (full journal)** | 5/5 | 5/5 | 5/5 | **5/5** | 0/28 | **0/10** | **100%** | **100%** |
| Combined, journal partly rolled over | 5/5 | 5/5 | 5/5 | 0/5 | 0/28 | 0/10 | 75% | 100% |
| MFT-only C1, C2, C5 (no journal) | 5/5 | 5/5 | 4/5 | 0/5 | 0/28 | 0/10 | 70% | 100% |

The true creation time (15 December 2026, 18:02-18:17 PKT) was recovered for **20 of 20** forged files,
which contradicts the suspect's claim that IT placed them on the drive in 2025.
See [`docs/CASE_FINDINGS.md`](docs/CASE_FINDINGS.md) and the sample report in [`reports/`](reports/).

![Detector output on the evidence volume](docs/screenshots/04_analyze.png)

![HTML report](docs/screenshots/08_report_summary_timeline.png)

More screenshots (evidence build, tests, single-file inspection, tunnelling, MFT-only mode, report
evaluation) are in [`docs/screenshots/`](docs/screenshots/). The project proposal is
[`docs/Project_Proposal.pdf`](docs/Project_Proposal.pdf) and the presentation is
[`docs/NTFS_Timestomping_Project_Slides.pptx`](docs/NTFS_Timestomping_Project_Slides.pptx).

## Quick start (Linux, macOS or Windows; Python 3.9+, no packages needed)

```bash
git clone https://github.com/mzain2004/NTFS-timestamping-Project.git
cd NTFS-timestamping-Project
gunzip -k evidence/EVIDENCE_USB.img.gz          # Windows: 7-Zip, or python -m gzip -d

python3 detect_timestomp.py analyze \
    --image evidence/EVIDENCE_USB.img \
    --usn   evidence/extracted/UsnJrnl_J.bin \
    --ground-truth evidence/ground_truth.csv \
    --tz +05:00 --out reports
```

Then open `reports/report.html`. `bash scripts/demo.sh` runs the whole demonstration (hash check,
volume info, detection, evaluation and a close look at the key exhibit).

### Commands

| Command | What it does |
|---|---|
| `analyze` | Runs C1-C5 on every user file, prints flagged files, optionally evaluates against a ground truth, writes `report.html`, `report.md`, `results.json`, `results.csv` |
| `inspect` | Shows all eight timestamps and every journal session of one file, with each finding explained (like TSK `istat`) |
| `export` | Exports `$MFT` and `$J` from an image and writes MFTECmd-style CSVs for Timeline Explorer |
| `info` | Boot-sector details and MD5 / SHA-1 / SHA-256 of the image |

Evidence can be given as a raw image (`--image`, with `--offset` for a partition inside a disk image),
an exported `$MFT` (`--mft`), or MFTECmd CSV output (`--mft-csv`). The journal can be an exported `$J`
(`--usn`), MFTECmd's `$J` CSV (`--j-csv`), or read from `$Extend\$UsnJrnl` inside the image
automatically. `--no-journal` gives MFT-only mode.

```text
python3 detect_timestomp.py inspect --image evidence/EVIDENCE_USB.img --usn evidence/extracted/UsnJrnl_J.bin \
        --path 'Finance\Q4_Salary_Sheet.xlsx' --tz +05:00
```

## How detection works

NTFS keeps two sets of MACB timestamps per file: `$STANDARD_INFORMATION` (`$SI`, what Explorer shows,
writable from user mode with `SetFileTime`) and `$FILE_NAME` (`$FN`, normally written only by the
kernel). The USN journal (`$UsnJrnl:$J`) separately logs every change with a system timestamp and reason
flags such as `FileCreate`, `DataExtend` and `BasicInfoChange`.

| Check | Rule | Weight | Benign explanation the tool looks for |
|---|---|---|---|
| **C1** SI<FN | `$SI` Born earlier than `$FN` Born | strong | filename tunnelling seen in the journal |
| **C2** Zero sub-seconds | `$SI` Born or Modified has `.0000000` | weak | Modified time copied from the source inside the creation session (copy, ZIP extraction) |
| **C3** Journal BasicInfoChange | a journal session that changed only basic info, with no data written | weak | none (attribute changes look the same, so it is weak on its own) |
| **C4** Journal creation mismatch | `$SI` Born (or Modified, if the file was not a copy) earlier than the journal `FileCreate` of that MFT entry | strong | filename tunnelling |
| **C5** MFT entry order | claimed birth more than a day older than the `$FN` birth of at least two earlier-allocated MFT entries | weak | filename tunnelling |

**Verdict:** *Timestomped* if any unexplained strong indicator or two weak ones; *Suspicious* if one weak
indicator; otherwise *Clean*. The **baseline** reproduces MFTECmd: a file is flagged when `SI<FN` or
`uSecZeros` is true. When the input is MFTECmd CSV, its own flag columns are used.

**Recovery:** for a Timestomped file, the true creation time is taken from the journal `FileCreate`
record, or from `$FN` Born when only `$SI` was forged.

## The four forging methods

| ID | Tool | What it changes | Caught by baseline? | Caught by combined? |
|---|---|---|---|---|
| M1 | PowerShell `(Get-Item f).CreationTime = ...` | `$SI` B, M, A; whole seconds | yes | yes |
| M2 | NirSoft BulkFileChanger | `$SI` B, M, A; whole seconds | yes | yes |
| M3 | nTimestomp (nTimetools) | all four `$SI`, chosen sub-seconds | only if not moved afterwards | yes |
| M4 | SetMACE | all four `$SI` and `$FN`, raw volume write | no | yes (C4, needs journal) |

One file each of M1, M2 and M3 was moved to another folder after forging. Windows refreshes `$FN` from
`$SI` on a move, which silently defeats C1; this is why the baseline misses one M3 file.

## Build the evidence volume yourself (Linux)

```bash
sudo apt install ntfs-3g
sudo python3 -m lab.build_evidence --out evidence
```

`lab/scenario.py` defines every action of the case with its true time; `lab/build_evidence.py`
formats a raw image with `mkntfs`, replays the file operations through `ntfs-3g` (so MFT entries are
allocated in true chronological order), writes the timestamps that Windows and each forging tool leave
into the raw `$SI` / `$FN` attributes (with correct update-sequence fixups), writes the matching USN
journal, hashes the image and produces `ground_truth.csv` and `actions_log.csv`.
Full details and the modelling assumptions are in [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md).
The procedure for the Windows lab with real tools (VHD, FTK Imager, MFTECmd) is in
[`docs/WINDOWS_LAB.md`](docs/WINDOWS_LAB.md).

## Repository layout

```text
detect_timestomp.py          entry point
tsdetect/
  mft.py                     $MFT record parser: fixups, $SI, $FN, $DATA, data runs
  image.py                   raw NTFS image reader: boot sector, $MFT and $UsnJrnl:$J extraction, hashing
  usn.py                     USN_RECORD_V2/V3 parser and writer, session grouping
  model.py                   common file model; MFTECmd CSV import and export
  detector.py                checks C1-C5, verdicts, true-time recovery
  evaluate.py                ground-truth metrics (recall per method, FP rate, precision, recovery)
  report.py                  HTML, Markdown, JSON and CSV reports
  cli.py                     analyze / inspect / export / info
lab/                         scenario definition and evidence builder
evidence/                    EVIDENCE_USB.img.gz, hashes, extracted $MFT and $J, ground truth, MFTECmd-format CSVs
reports/                     sample output of the demo run
tests/                       26 pytest tests (unit and end-to-end)
docs/                        methodology, Windows lab procedure, case findings
scripts/demo.sh              one-command demonstration
```

## Tests

```bash
pip install pytest
python3 -m pytest -v
```

The tests cover FILETIME conversion, fixups and data runs, USN V2/V3 parsing, each check on hand-made
cases (including tunnelling and copy explanations), and an end-to-end run on the evidence volume.
GitHub Actions runs them on every push.

## Limitations

* **The journal on the test volume is synthesised.** `ntfs-3g` does not maintain a USN journal, so the
  builder writes the records Windows would have written for the same actions. The parser reads real
  `$J` files (V2 and V3) and real images, but the detection rates above should be confirmed on the
  Windows VHD described in the proposal.
* Tool effects are modelled from published descriptions (see `docs/METHODOLOGY.md`). In particular,
  SetMACE is assumed to leave no `BasicInfoChange` record because it writes to the raw volume.
* Journal checks fail once the relevant records roll over (the "partly rolled over" row above).
* Directory index (`$I30`) copies of `$FN`, `$LogFile` and MFT attribute lists are not analysed.
* The dataset is small (58 files); results show trends, not general statistics.

## References

1. J. Oh, S. Lee, H. Hwang, "Forensic Detection of Timestamp Manipulation for Digital Forensic Investigation," *IEEE Access*, 12, 72544-72565, 2024. doi:10.1109/ACCESS.2024.3395644
2. D. Palmbach, F. Breitinger, "Artifacts for Detecting Timestamp Manipulation in NTFS on Windows and Their Reliability," *FSI: Digital Investigation*, 32, 300920, 2020.
3. Kroll, "Anti-Forensic Tactics: Detecting and Analyzing Timestomping with KAPE," 2022.
4. MITRE ATT&CK, Indicator Removal: Timestomp (T1070.006).
5. B. Carrier, *File System Forensic Analysis*, Addison-Wesley, 2005.
6. E. Zimmerman, MFTECmd, https://github.com/EricZimmerman/MFTECmd

The case and all data are fictional. Released under the MIT licence.
