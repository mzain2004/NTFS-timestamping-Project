"""The test scenario from Section 8 of the proposal, as data.

Case: an employee (Mr. X) copies a confidential salary sheet and design
documents onto a USB drive (volume EVIDENCE_USB) on 15 December 2026 shortly
before resigning, then backdates them to 2025 so they look like routine files
placed there months earlier by IT.

Every action below has a *true* time. The builder turns the list into a real
NTFS volume, the matching $UsnJrnl:$J, and a ground-truth CSV.

All times are Pakistan Standard Time (UTC+05:00) and converted to UTC.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

PKT = timezone(timedelta(hours=5))
SEED = 334  # course code, keeps the build reproducible


def pkt(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=PKT)


@dataclass
class Op:
    when: datetime
    kind: str  # mkdir | create | modify | copy | extract | attrib | move | delete | tunnel_save | stomp
    path: str
    group: str = ""  # normal | edge | forged (for files that end up in ground truth)
    case: str = ""
    method: str = ""  # M1..M4 for stomp
    forged_to: datetime | None = None
    source_mtime: datetime | None = None
    source_zero_subsec: bool = False
    new_path: str = ""
    size: int = 0
    params: dict = field(default_factory=dict)


FORMAT_TIME = pkt("2026-11-30 10:15:00")

DIRS = ["Documents", "Documents\\Reports", "Design", "Design\\Drawings", "Finance", "Photos",
        "Archive", "Tools", "Tools\\PortableNotes", "Handover"]

NORMAL_FILES = [
    "Documents\\meeting_notes_week48.docx", "Documents\\project_plan.docx", "Documents\\todo.txt",
    "Documents\\Reports\\status_report_nov.docx", "Documents\\Reports\\status_report_dec.docx",
    "Documents\\Reports\\kpi_summary.xlsx", "Documents\\vendor_contacts.xlsx",
    "Documents\\training_slides.pptx", "Documents\\policy_acknowledgement.pdf",
    "Documents\\readme.txt",
    "Design\\logo_v1.png", "Design\\logo_v2.png", "Design\\brochure_draft.pdf",
    "Design\\Drawings\\floor_plan_A.dwg", "Design\\Drawings\\floor_plan_B.dwg",
    "Design\\colour_palette.txt", "Finance\\expense_claim_nov.xlsx", "Finance\\Budget_Notes.docx",
    "Finance\\invoice_1182.pdf", "Finance\\invoice_1183.pdf",
    "Photos\\team_lunch_01.jpg", "Photos\\team_lunch_02.jpg", "Photos\\site_visit_01.jpg",
    "Photos\\site_visit_02.jpg", "Photos\\site_visit_03.jpg",
    "Archive\\old_notes.txt", "Archive\\backup_list.txt", "Documents\\leave_request.docx",
    "Documents\\handbook_extract.pdf", "Documents\\phone_list.txt",
]

# (path, case, source modified time, zero sub-seconds at source)
EDGE_COPIES = [
    ("Documents\\Reports\\annual_report_2025.pdf", "copied from another drive", "2025-12-20 16:42:10", False),
    ("Design\\brand_guidelines.pdf", "copied from another drive", "2026-03-04 11:05:37", False),
    ("Photos\\camera_IMG_2041.jpg", "copied from camera SD card (FAT32)", "2026-11-28 13:20:44", True),
    ("Documents\\hr_forms.docx", "copied from another drive", "2026-10-02 09:14:51", False),
]
EDGE_EXTRACTS = [
    ("Archive\\site_photos_2025\\IMG_0001.jpg", "extracted from ZIP", "2025-07-11 10:21:06"),
    ("Archive\\site_photos_2025\\IMG_0002.jpg", "extracted from ZIP", "2025-07-11 10:23:44"),
    ("Archive\\site_photos_2025\\captions.txt", "extracted from ZIP", "2025-07-12 08:02:18"),
    ("Tools\\PortableNotes\\PortableNotes.exe", "portable application unpacked", "2024-05-30 14:00:00"),
]

# (path, method, forged claimed time, moved-after-forging-to or "")
FORGED = [
    ("Finance\\Q4_Salary_Sheet.xlsx", "M4", "2025-09-03 10:12:44", ""),
    ("Design\\Drawings\\product_x_cad_rev7.dwg", "M1", "2025-08-14 09:30:00", ""),
    ("Design\\Drawings\\product_x_cad_rev8.dwg", "M1", "2025-08-14 09:45:00", ""),
    ("Design\\product_x_spec.docx", "M1", "2025-08-20 11:00:00", ""),
    ("Design\\product_x_bom.xlsx", "M1", "2025-08-21 15:10:00", ""),
    ("Design\\product_x_render.png", "M1", "2025-08-22 16:20:00", "Archive\\product_x_render.png"),
    ("Design\\supplier_pricing.xlsx", "M2", "2025-09-10 10:00:00", ""),
    ("Design\\product_y_concept.pdf", "M2", "2025-09-11 12:30:00", ""),
    ("Design\\product_y_spec.docx", "M2", "2025-09-12 14:15:00", "Handover\\product_y_spec.docx"),
    ("Finance\\pricing_model_2027.xlsx", "M2", "2025-09-15 09:05:00", ""),
    ("Finance\\client_list_full.xlsx", "M2", "2025-09-16 13:40:00", ""),
    ("Design\\Drawings\\assembly_jig.dwg", "M3", "2025-10-01 10:11:12", ""),
    ("Design\\tooling_notes.docx", "M3", "2025-10-02 11:22:33", ""),
    ("Design\\patent_draft.docx", "M3", "2025-10-03 12:33:44", "Archive\\patent_draft.docx"),
    ("Finance\\bonus_plan_2027.xlsx", "M3", "2025-10-06 09:44:55", ""),
    ("Finance\\board_minutes_dec.docx", "M3", "2025-10-07 15:55:06", ""),
    ("Design\\product_z_roadmap.pptx", "M4", "2025-08-28 09:17:23", ""),
    ("Design\\Drawings\\mould_design.dwg", "M4", "2025-08-29 14:48:51", ""),
    ("Finance\\salary_bands_2027.xlsx", "M4", "2025-09-04 16:03:19", ""),
    ("Handover\\design_review_notes.docx", "M4", "2025-09-05 11:39:07", ""),
]


def build_ops() -> list[Op]:
    rng = random.Random(SEED)
    ops: list[Op] = []
    t = FORMAT_TIME + timedelta(minutes=5)
    for d in DIRS:
        ops.append(Op(t, "mkdir", d))
        t += timedelta(seconds=rng.randint(3, 20))

    # Benign normal files, created over 1-14 Dec 2026 during office hours.
    day0 = pkt("2026-12-01 09:00:00")
    times = sorted(day0 + timedelta(days=rng.randint(0, 13), minutes=rng.randint(0, 8 * 60),
                                    seconds=rng.randint(0, 59)) for _ in NORMAL_FILES)
    for path, when in zip(NORMAL_FILES, times):
        fixed = {"Finance\\Budget_Notes.docx": "2026-12-03 11:20:07",
                 "Archive\\old_notes.txt": "2026-12-02 10:05:41",
                 "Documents\\policy_acknowledgement.pdf": "2026-12-04 12:31:09"}
        if path in fixed:
            when = pkt(fixed[path])
        ops.append(Op(when, "create", path, group="normal", case="normal file",
                      size=rng.choice([600, 3_000, 18_000, 52_000])))
        if rng.random() < 0.35:  # some files are edited later
            ops.append(Op(when + timedelta(hours=rng.randint(1, 40)), "modify", path))
    # A normal file moved to another folder (benign rename/move).
    ops.append(Op(pkt("2026-12-12 15:02:11"), "move", "Archive\\old_notes.txt",
                  new_path="Documents\\old_notes.txt"))

    # Benign edge cases.
    t = pkt("2026-12-09 14:30:00")
    for path, case, src, zero in EDGE_COPIES:
        ops.append(Op(t, "copy", path, group="edge", case=case, source_mtime=pkt(src),
                      source_zero_subsec=zero, size=rng.choice([30_000, 120_000])))
        t += timedelta(seconds=rng.randint(5, 40))
    t = pkt("2026-12-10 16:05:00")
    ops.append(Op(t - timedelta(seconds=30), "mkdir", "Archive\\site_photos_2025"))
    for path, case, src in EDGE_EXTRACTS:
        ops.append(Op(t, "extract", path, group="edge", case=case, source_mtime=pkt(src),
                      size=rng.choice([25_000, 90_000])))
        t += timedelta(seconds=2)
    # Application "safe save" of Budget_Notes.docx (temp file + rename): NTFS
    # filename tunnelling gives the new file the old file's creation time.
    ops.append(Op(pkt("2026-12-09 10:00:00"), "tunnel_save", "Finance\\Budget_Notes.docx",
                  group="edge", case="application safe-save (filename tunnelling)", size=21_000))
    # Read-only attribute set on an existing file (BasicInfoChange, no data change).
    ops.append(Op(pkt("2026-12-12 09:41:30"), "attrib", "Documents\\policy_acknowledgement.pdf",
                  group="edge", case="attribute change (attrib +r)"))

    # The incident: 15 Dec 2026 evening.
    t = pkt("2026-12-15 18:02:00")
    for path, method, _claimed, _moved in FORGED:
        ops.append(Op(t, "copy", path, group="forged", case="copied from company laptop",
                      source_mtime=pkt("2026-12-01 09:00:00") + timedelta(
                          days=rng.randint(0, 13), minutes=rng.randint(0, 600), seconds=rng.randint(0, 59)),
                      size=rng.choice([40_000, 160_000, 600_000])))
        t += timedelta(seconds=rng.randint(20, 70))
    t = pkt("2026-12-15 18:41:00")
    for path, method, claimed, moved in FORGED:
        ops.append(Op(t, "stomp", path, group="forged", method=method, forged_to=pkt(claimed)))
        if moved:
            ops.append(Op(t + timedelta(minutes=3), "move", path, new_path=moved))
        t += timedelta(seconds=rng.randint(40, 120))
    return sorted(ops, key=lambda o: o.when)
