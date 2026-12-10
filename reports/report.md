# Timestomping detection report: EVIDENCE_USB timestomping examination

Case DF-CY334-2026-01. Examiners: M. Zain, Ahmad Murtaza, Abdullah Bashir. Times in UTC+05:00.

Files analysed: **58**, Timestomped: **20**, Suspicious: **1**, Clean: **37**. MFTECmd flags alone would flag 19.

## Files judged Timestomped

| MFT # | File | Claimed creation ($SI) | Recovered true creation | Source | Checks |
|---|---|---|---|---|---|
| 113 | .\Finance\Q4_Salary_Sheet.xlsx | 2025-09-03 10:12:44.6086088 | 2026-12-15 18:02:00.4474125 | USN journal FileCreate | C4 C5 |
| 114 | .\Design\Drawings\product_x_cad_rev7.dwg | 2025-08-14 09:30:00.0000000 | 2026-12-15 18:02:32.0868483 | USN journal FileCreate | C1 C2 C3 C4 C5 |
| 115 | .\Design\Drawings\product_x_cad_rev8.dwg | 2025-08-14 09:45:00.0000000 | 2026-12-15 18:03:11.9170829 | USN journal FileCreate | C1 C2 C3 C4 C5 |
| 116 | .\Design\product_x_spec.docx | 2025-08-20 11:00:00.0000000 | 2026-12-15 18:03:59.9937489 | USN journal FileCreate | C1 C2 C3 C4 C5 |
| 117 | .\Design\product_x_bom.xlsx | 2025-08-21 15:10:00.0000000 | 2026-12-15 18:05:06.9522005 | USN journal FileCreate | C1 C2 C3 C4 C5 |
| 118 | .\Archive\product_x_render.png | 2025-08-22 16:20:00.0000000 | 2026-12-15 18:05:47.7484246 | USN journal FileCreate | C2 C3 C4 C5 |
| 119 | .\Design\supplier_pricing.xlsx | 2025-09-10 10:00:00.0000000 | 2026-12-15 18:06:10.6644201 | USN journal FileCreate | C1 C2 C3 C4 C5 |
| 120 | .\Design\product_y_concept.pdf | 2025-09-11 12:30:00.0000000 | 2026-12-15 18:06:43.9290494 | USN journal FileCreate | C1 C2 C3 C4 C5 |
| 121 | .\Handover\product_y_spec.docx | 2025-09-12 14:15:00.0000000 | 2026-12-15 18:07:27.9521812 | USN journal FileCreate | C2 C3 C4 C5 |
| 122 | .\Finance\pricing_model_2027.xlsx | 2025-09-15 09:05:00.0000000 | 2026-12-15 18:08:30.2288443 | USN journal FileCreate | C1 C2 C3 C4 C5 |
| 123 | .\Finance\client_list_full.xlsx | 2025-09-16 13:40:00.0000000 | 2026-12-15 18:08:50.9489954 | USN journal FileCreate | C1 C2 C3 C4 C5 |
| 124 | .\Design\Drawings\assembly_jig.dwg | 2025-10-01 10:11:12.4003725 | 2026-12-15 18:09:58.4689562 | USN journal FileCreate | C1 C3 C4 C5 |
| 125 | .\Design\tooling_notes.docx | 2025-10-02 11:22:33.1612273 | 2026-12-15 18:10:45.3600859 | USN journal FileCreate | C1 C3 C4 C5 |
| 126 | .\Archive\patent_draft.docx | 2025-10-03 12:33:44.2690360 | 2026-12-15 18:11:54.7253751 | USN journal FileCreate | C3 C4 C5 |
| 127 | .\Finance\bonus_plan_2027.xlsx | 2025-10-06 09:44:55.2412774 | 2026-12-15 18:12:48.6777649 | USN journal FileCreate | C1 C3 C4 C5 |
| 128 | .\Finance\board_minutes_dec.docx | 2025-10-07 15:55:06.6668096 | 2026-12-15 18:13:49.6951537 | USN journal FileCreate | C1 C3 C4 C5 |
| 129 | .\Design\product_z_roadmap.pptx | 2025-08-28 09:17:23.7980228 | 2026-12-15 18:14:51.0920811 | USN journal FileCreate | C4 C5 |
| 130 | .\Design\Drawings\mould_design.dwg | 2025-08-29 14:48:51.0230336 | 2026-12-15 18:15:36.0637320 | USN journal FileCreate | C4 C5 |
| 131 | .\Finance\salary_bands_2027.xlsx | 2025-09-04 16:03:19.2058483 | 2026-12-15 18:15:59.6970861 | USN journal FileCreate | C4 C5 |
| 132 | .\Handover\design_review_notes.docx | 2025-09-05 11:39:07.9113951 | 2026-12-15 18:16:43.4607716 | USN journal FileCreate | C4 C5 |

## Suspicious (one weak indicator)

- `.\Documents\policy_acknowledgement.pdf`: 1 journal session(s) changed only basic info (timestamps/attributes) with no data written: 2026-12-12 09:41:30.1511739

## Evaluation

| Detector | M1 | M2 | M3 | M4 | FP normal | FP edge | Recall | Precision |
|---|---|---|---|---|---|---|---|---|
| MFTECmd flags (baseline: C1+C2) | 5/5 | 5/5 | 4/5 | 0/5 | 0/28 | 5/10 | 70% | 74% |
| Combined C1-C5 (full journal) | 5/5 | 5/5 | 5/5 | 5/5 | 0/28 | 0/10 | 100% | 100% |
| Combined (journal partly rolled over) | 5/5 | 5/5 | 5/5 | 0/5 | 0/28 | 0/10 | 75% | 100% |
| MFT-only C1,C2,C5 (no journal) | 5/5 | 5/5 | 4/5 | 0/5 | 0/28 | 0/10 | 70% | 100% |

True creation time recovered for 20/20 forged files.
