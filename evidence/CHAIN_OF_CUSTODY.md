# Chain of custody (fictional case DF-CY334-2026-01)

| Field | Value |
|---|---|
| Item | USB storage volume, label EVIDENCE_USB (test volume built for the project) |
| Seized from | Mr. X (fictional), 16 December 2026 |
| Acquisition | Raw (dd) image `EVIDENCE_USB.img`, hashes in `EVIDENCE_USB.img.hashes.txt` |
| Working copies | Decompressed copies only; the original image is never written to |

| # | Date / time (PKT) | Action | By | Hash verified |
|---|---|---|---|---|
| 1 | 16 Dec 2026 | Image acquired, MD5 / SHA-1 / SHA-256 recorded | Examiner team | n/a |
| 2 | 16 Dec 2026 | $MFT and $UsnJrnl:$J exported to `extracted/` | Examiner team | yes |
| 3 | 17 Dec 2026 | Analysis with tsdetect 1.0.0; reports in `reports/` | Examiner team | yes |

Examiners: M. Zain, Ahmad Murtaza, Abdullah Bashir.
