"""Run the whole pipeline on the committed EVIDENCE_USB image."""

import json

from tsdetect.cli import main
from tsdetect.detector import analyse
from tsdetect.evaluate import evaluate, load_ground_truth
from tsdetect.image import NTFSImage
from tsdetect.model import (entries_from_mftecmd_csv, entries_from_records, usn_from_mftecmd_csv,
                            write_mftecmd_csv, write_mftecmd_j_csv)
from tsdetect.usn import parse_journal


def load(image_path, journal_path):
    with NTFSImage(image_path) as img:
        entries = entries_from_records(img.records())
    return entries, parse_journal(journal_path.read_bytes())


def test_detects_all_forged_files_with_no_false_positives(image_path, journal_path, truth_path):
    entries, usn = load(image_path, journal_path)
    truth = load_ground_truth(truth_path)
    a = analyse(entries, usn)
    ev = evaluate({"combined": a, "mft-only": analyse(entries, None)}, truth, "combined")
    assert ev.matched == len(truth) == 58
    baseline, combined, mft_only = ev.scores
    assert combined.recall == 1.0 and combined.precision == 1.0
    assert combined.fp_normal[0] == combined.fp_edge[0] == 0
    assert baseline.per_method["M4"][0] == 0          # MFTECmd flags miss SetMACE
    assert baseline.fp_edge[0] > 0                    # ...and false-alarm on copies / ZIPs
    assert mft_only.per_method["M4"][0] == 0          # journal is required for M4
    assert ev.recovery_ok == ev.recovery_total == 20


def test_salary_sheet_true_time_recovered(image_path, journal_path):
    entries, usn = load(image_path, journal_path)
    r = next(x for x in analyse(entries, usn).results if x.file.name == "Q4_Salary_Sheet.xlsx")
    assert r.verdict == "Timestomped"
    from tsdetect.timeutil import format_filetime
    assert format_filetime(r.recovered_created, 300).startswith("2026-12-15 18:0")
    assert format_filetime(r.file.si.created, 300).startswith("2025-09-03")


def test_mftecmd_csv_round_trip_gives_same_verdicts(image_path, journal_path, tmp_path):
    entries, usn = load(image_path, journal_path)
    write_mftecmd_csv(entries, tmp_path / "mft.csv")
    write_mftecmd_j_csv(usn, tmp_path / "j.csv")
    a1 = {r.file.path: r.verdict for r in analyse(entries, usn).results}
    a2 = {r.file.path: r.verdict for r in analyse(entries_from_mftecmd_csv(tmp_path / "mft.csv"),
                                                   usn_from_mftecmd_csv(tmp_path / "j.csv")).results}
    assert a1 == a2


def test_cli_writes_reports(image_path, journal_path, truth_path, tmp_path, capsys):
    rc = main(["analyze", "--image", str(image_path), "--usn", str(journal_path), "--ground-truth",
               str(truth_path), "--out", str(tmp_path), "--tz", "+05:00", "--no-hash"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Timestomped: 20" in out
    data = json.loads((tmp_path / "results.json").read_text())
    assert data["summary"]["Timestomped"] == 20
    assert (tmp_path / "report.html").read_text().count("b-Timestomped") >= 20


def test_cli_inspect_and_info(image_path, journal_path, capsys):
    assert main(["inspect", "--image", str(image_path), "--usn", str(journal_path), "--no-hash",
                 "--path", "Q4_Salary_Sheet.xlsx"]) == 0
    assert "Verdict: Timestomped" in capsys.readouterr().out
    assert main(["info", "--image", str(image_path)]) == 0
    assert "EVIDENCE_USB" in capsys.readouterr().out
