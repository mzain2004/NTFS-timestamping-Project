# Evidence package

| File | Content |
|---|---|
| `EVIDENCE_USB.img.gz` | the 48 MiB raw NTFS volume, gzip-compressed (`gunzip -k` before use) |
| `EVIDENCE_USB.img.hashes.txt` | MD5, SHA-1 and SHA-256 of the uncompressed image at acquisition |
| `extracted/MFT.bin` | `$MFT` exported from the image |
| `extracted/UsnJrnl_J.bin` | `$UsnJrnl:$J`, USN_RECORD_V2 records (synthesised, see docs/METHODOLOGY.md) |
| `extracted/UsnJrnl_J_partial.bin` | the same journal after roll-over: records before 15 Dec 2026 18:30 PKT removed |
| `mftecmd_format/MFT_Output.csv`, `J_Output.csv` | MFTECmd-style CSVs for Timeline Explorer |
| `ground_truth.csv` | group (normal / edge / forged), method, MFT entry, true and claimed creation time of every file |
| `actions_log.csv` | every action of the scenario with its true time |
| `CHAIN_OF_CUSTODY.md` | chain-of-custody record |

Verify before analysis: `gunzip -k EVIDENCE_USB.img.gz && sha256sum EVIDENCE_USB.img`.
