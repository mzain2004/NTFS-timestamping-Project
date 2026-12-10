"""Command-line interface: ``python detect_timestomp.py <command> ...``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .detector import CHECK_NAMES, Analysis, analyse
from .evaluate import METHODS, evaluate, load_ground_truth
from .image import NTFSImage, hash_file
from .mft import detect_record_size, iter_records
from .model import (FileEntry, entries_from_mftecmd_csv, entries_from_records, usn_from_mftecmd_csv,
                    write_mftecmd_csv, write_mftecmd_j_csv)
from .report import CaseInfo, write_csv, write_html, write_json, write_markdown
from .timeutil import format_filetime, human_delta
from .usn import UsnRecord, parse_journal

# ---------------------------------------------------------------- colours

_COLOUR = sys.stdout.isatty() or os.environ.get("FORCE_COLOR")


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOUR else text


RED, AMBER, GREEN, BOLD, DIM, CYAN = "1;31", "1;33", "1;32", "1", "2", "1;36"
VERDICT_COLOUR = {"Timestomped": RED, "Suspicious": AMBER, "Clean": GREEN}


def banner() -> None:
    print(c("=" * 78, CYAN))
    print(c(f"  tsdetect {__version__}  |  NTFS timestomping detector ($MFT + USN journal)", BOLD))
    print(c("  CY334 Digital Forensics project - after Oh, Lee & Hwang, IEEE Access 2024", DIM))
    print(c("=" * 78, CYAN))


def parse_tz(text: str) -> int:
    if not text or text.upper() == "UTC":
        return 0
    sign = -1 if text.startswith("-") else 1
    hh, _, mm = text.lstrip("+-").partition(":")
    return sign * (int(hh) * 60 + int(mm or 0))


# ---------------------------------------------------------------- loading

def load_inputs(args) -> tuple[list[FileEntry], list[UsnRecord] | None, CaseInfo]:
    case = CaseInfo(tz_minutes=parse_tz(args.tz))
    if args.examiner:
        case.examiner = args.examiner
    if args.case_name:
        case.case_name = args.case_name
    usn: list[UsnRecord] | None = None
    if args.image:
        print(f"[*] Opening image {args.image}")
        with NTFSImage(args.image, offset=args.offset) as img:
            b = img.boot
            records = img.records()
            entries = entries_from_records(records)
            case.evidence = str(args.image)
            case.volume = {"Volume label": img.volume_label(), "Volume serial": f"{b.serial:016X}",
                           "Cluster size": f"{b.cluster_size} bytes",
                           "Volume size": f"{b.volume_size / 1048576:.1f} MiB",
                           "MFT records": len(records)}
            print(f"    NTFS volume '{case.volume['Volume label']}', serial {b.serial:016X}, "
                  f"{b.cluster_size} B clusters, {len(records)} MFT records")
            if not args.no_hash:
                case.evidence_hashes = hash_file(args.image)
                print(f"    MD5  {case.evidence_hashes['md5']}")
                print(f"    SHA1 {case.evidence_hashes['sha1']}")
            if not args.usn and not args.j_csv and not args.no_journal:
                j = img.read_usn_journal(records)
                if j:
                    usn = parse_journal(j)
                    case.sources["USN journal"] = "$Extend\\$UsnJrnl:$J inside the image"
    elif args.mft:
        data = Path(args.mft).read_bytes()
        entries = entries_from_records(list(iter_records(data, detect_record_size(data))))
        case.evidence = str(args.mft)
        print(f"[*] Parsed $MFT file {args.mft}: {len(data) // detect_record_size(data)} records")
    elif args.mft_csv:
        entries = entries_from_mftecmd_csv(args.mft_csv)
        case.evidence = str(args.mft_csv)
        print(f"[*] Loaded MFTECmd $MFT CSV {args.mft_csv}: {len(entries)} entries")
    else:
        raise SystemExit("error: give --image, --mft or --mft-csv")
    if not args.no_journal:
        if args.usn:
            usn = parse_journal(Path(args.usn).read_bytes())
            case.sources["USN journal"] = str(args.usn)
        elif args.j_csv:
            usn = usn_from_mftecmd_csv(args.j_csv)
            case.sources["USN journal"] = str(args.j_csv)
    if usn:
        first = min(r.timestamp for r in usn)
        last = max(r.timestamp for r in usn)
        print(f"[*] USN journal: {len(usn)} records, {format_filetime(first, case.tz_minutes)[:19]} .. "
              f"{format_filetime(last, case.tz_minutes)[:19]} ({case.tz_label})")
    else:
        print(c("[!] No USN journal: checks C3 and C4 are disabled (MFT-only mode)", AMBER))
        case.sources["USN journal"] = "not available"
    return entries, usn, case


# ---------------------------------------------------------------- printing

def print_results(a: Analysis, case: CaseInfo, show_all: bool) -> None:
    tz = case.tz_minutes
    counts = {"Timestomped": 0, "Suspicious": 0, "Clean": 0}
    for r in a.results:
        counts[r.verdict] += 1
    print()
    print(c(f"Analysed {len(a.results)} user files", BOLD) + "   "
          + "   ".join(c(f"{k}: {v}", VERDICT_COLOUR[k]) for k, v in counts.items())
          + "   " + f"MFTECmd flags: {sum(r.baseline_flagged for r in a.results)}")
    print()
    hdr = f"{'MFT#':>5}  {'Verdict':<12} {'Checks':<15} {'Claimed born ($SI)':<20} {'True born':<20} Path"
    print(c(hdr, BOLD))
    print(c("-" * 110, DIM))
    for r in a.results:
        if r.verdict == "Clean" and not show_all:
            continue
        rec = format_filetime(r.recovered_created, tz)[:19] if r.recovered_created else "-"
        line = (f"{r.file.entry:>5}  {c(f'{r.verdict:<12}', VERDICT_COLOUR[r.verdict])} "
                f"{','.join(r.fired) or '-':<15} {format_filetime(r.file.si.created, tz)[:19]:<20} "
                f"{rec:<20} {r.file.path}")
        print(line)
    if not show_all:
        print(c(f"  ({counts['Clean']} Clean files hidden; use --all to list them)", DIM))


def print_evaluation(ev) -> None:
    print()
    print(c("Evaluation against ground truth", BOLD))
    print(c("-" * 110, DIM))
    hdr = f"{'Detector':<38}" + "".join(f"{m:>7}" for m in METHODS) + f"{'FP-norm':>9}{'FP-edge':>9}{'Recall':>8}{'Prec.':>7}{'F1':>6}"
    print(c(hdr, BOLD))
    for s in ev.scores:
        cells = "".join(f"{f'{d}/{t}':>7}" for d, t in (s.per_method.get(m, (0, 0)) for m in METHODS))
        print(f"{s.name[:37]:<38}{cells}{f'{s.fp_normal[0]}/{s.fp_normal[1]}':>9}"
              f"{f'{s.fp_edge[0]}/{s.fp_edge[1]}':>9}{s.recall:>8.0%}{s.precision:>7.0%}{s.f1:>6.2f}")
    print(f"True creation time recovered for {ev.recovery_ok}/{ev.recovery_total} forged files (within 2 s).")
    if ev.unmatched_truth:
        print(c(f"[!] {len(ev.unmatched_truth)} ground-truth files not found on the volume", AMBER))


# ---------------------------------------------------------------- commands

def cmd_analyze(args) -> int:
    banner()
    entries, usn, case = load_inputs(args)
    analysis = analyse(entries, usn, include_dirs=args.include_dirs, tz_minutes=case.tz_minutes)
    print_results(analysis, case, args.all)

    evaluation = None
    if args.ground_truth:
        truth = load_ground_truth(args.ground_truth)
        label = "Combined C1-C5 (full journal)" if usn else "MFT-only C1,C2,C5"
        analyses = {label: analysis}
        for spec in args.variant or []:
            name, _, path = spec.partition("=")
            analyses[name] = analyse(entries, parse_journal(Path(path).read_bytes()) if path else None,
                                     include_dirs=args.include_dirs)
        if usn and not args.variant:
            analyses["MFT-only C1,C2,C5 (no journal)"] = analyse(entries, None, include_dirs=args.include_dirs)
        evaluation = evaluate(analyses, truth, label)
        print_evaluation(evaluation)

    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        write_html(out / "report.html", analysis, case, evaluation)
        write_markdown(out / "report.md", analysis, case, evaluation)
        write_json(out / "results.json", analysis, case, evaluation)
        write_csv(out / "results.csv", analysis, case.tz_minutes)
        print()
        print(c("Reports written:", BOLD))
        for n in ("report.html", "report.md", "results.json", "results.csv"):
            print(f"    {out / n}")
    flagged = sum(r.flagged for r in analysis.results)
    return 1 if flagged and args.fail_on_detect else 0


def cmd_inspect(args) -> int:
    """Show every timestamp and journal session for one file (like TSK's istat)."""
    banner()
    entries, usn, case = load_inputs(args)
    tz = case.tz_minutes
    target = None
    for e in entries:
        if (args.entry is not None and e.entry == args.entry) or (
                args.path and e.path.lower().endswith(args.path.lower().replace("/", "\\"))):
            target = e
            break
    if target is None:
        print("file not found")
        return 2
    a = analyse(entries, usn, include_dirs=True, tz_minutes=case.tz_minutes)
    r = next(x for x in a.results if x.file.entry == target.entry)
    e = target
    print()
    print(c(f"MFT entry {e.entry} (sequence {e.sequence}): {e.path}", BOLD) + f"   {e.size} bytes")
    print(f"{'':18}{'$STANDARD_INFORMATION':<30}{'$FILE_NAME':<30}")
    for label, si, fn in (("Created (B)", e.si.created, e.fn.created), ("Modified (M)", e.si.modified, e.fn.modified),
                          ("MFT changed (C)", e.si.changed, e.fn.changed), ("Accessed (A)", e.si.accessed, e.fn.accessed)):
        print(f"  {label:<16}{format_filetime(si, tz):<30}{format_filetime(fn, tz):<30}")
    if r.sessions:
        print()
        print(c("USN journal sessions for this entry:", BOLD))
        for s in r.sessions:
            print(f"  {format_filetime(s.start, tz)}  {s.reason_text:<55} {', '.join(s.names)}")
    print()
    print(c("Findings:", BOLD))
    for f in r.findings:
        tag = c("explained", GREEN) if f.explained else c(f.severity, RED if f.severity == "strong" else AMBER)
        print(f"  {f.check} {CHECK_NAMES[f.check]:<26} [{tag}] {f.detail}")
        if f.explained:
            print(c(f"       -> {f.explanation}", DIM))
    if not r.findings:
        print("  none")
    print()
    print("Verdict: " + c(r.verdict, VERDICT_COLOUR[r.verdict]) + f"  (score {r.score})")
    if r.recovered_created:
        print(f"True creation time: {format_filetime(r.recovered_created, tz)} ({case.tz_label}) "
              f"from {r.recovered_source}; claimed time is {human_delta(r.recovered_created - e.si.created)} earlier")
    return 0


def cmd_export(args) -> int:
    """Export $MFT and $J from an image, plus MFTECmd-style CSVs."""
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with NTFSImage(args.image, offset=args.offset) as img:
        records = img.records()
        (out / "MFT.bin").write_bytes(img.read_mft())
        write_mftecmd_csv(entries_from_records(records), out / "MFT_Output.csv")
        j = img.read_usn_journal(records)
        print(f"$MFT -> {out / 'MFT.bin'} and {out / 'MFT_Output.csv'}")
        if j:
            (out / "UsnJrnl_J.bin").write_bytes(j)
            write_mftecmd_j_csv(parse_journal(j), out / "J_Output.csv")
            print(f"$J   -> {out / 'UsnJrnl_J.bin'}")
        else:
            print("no $UsnJrnl on this volume")
    if args.usn:
        write_mftecmd_j_csv(parse_journal(Path(args.usn).read_bytes()), out / "J_Output.csv")
        print(f"$J CSV -> {out / 'J_Output.csv'}")
    return 0


def cmd_info(args) -> int:
    with NTFSImage(args.image, offset=args.offset) as img:
        b = img.boot
        print(f"Image          {args.image}")
        print(f"Volume label   {img.volume_label()}")
        print(f"Serial         {b.serial:016X}")
        print(f"Bytes/sector   {b.bytes_per_sector}")
        print(f"Cluster size   {b.cluster_size}")
        print(f"Volume size    {b.volume_size} bytes")
        print(f"$MFT at LCN    {b.mft_lcn} ({b.mft_lcn * b.cluster_size:#x}), record size {b.record_size}")
        print(f"$MFT size      {img.mft_size} bytes ({img.mft_size // b.record_size} records)")
        print(f"USN journal    {'present' if img.read_usn_journal() else 'not present'}")
    for k, v in hash_file(args.image).items():
        print(f"{k.upper():<14} {v}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="detect_timestomp.py",
                                description="Detect NTFS timestamp forgery (timestomping) by correlating "
                                            "$STANDARD_INFORMATION, $FILE_NAME and the USN journal.")
    p.add_argument("--version", action="version", version=f"tsdetect {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def inputs(sp):
        g = sp.add_argument_group("evidence input (choose one)")
        g.add_argument("--image", help="raw NTFS volume image (dd / .img / .raw)")
        g.add_argument("--offset", type=int, default=0, help="byte offset of the NTFS volume in the image")
        g.add_argument("--mft", help="exported $MFT file")
        g.add_argument("--mft-csv", help="MFTECmd CSV output for $MFT")
        j = sp.add_argument_group("journal input")
        j.add_argument("--usn", help="exported $UsnJrnl:$J file")
        j.add_argument("--j-csv", help="MFTECmd CSV output for $J")
        j.add_argument("--no-journal", action="store_true", help="ignore the journal (MFT-only mode)")
        sp.add_argument("--tz", default="UTC", help="display offset, e.g. +05:00 for PKT (default UTC)")
        sp.add_argument("--no-hash", action="store_true", help="skip hashing the image")
        sp.add_argument("--examiner", help="examiner name(s) for the report")
        sp.add_argument("--case-name", help="case title for the report")

    a = sub.add_parser("analyze", help="run checks C1-C5 and write reports")
    inputs(a)
    a.add_argument("--ground-truth", help="ground-truth CSV to evaluate detection rates")
    a.add_argument("--variant", action="append",
                   help="extra evaluation run NAME=JOURNAL_PATH (empty path = no journal); repeatable")
    a.add_argument("--out", help="directory for report.html / report.md / results.json / results.csv")
    a.add_argument("--all", action="store_true", help="also list Clean files")
    a.add_argument("--include-dirs", action="store_true", help="analyse directories as well as files")
    a.add_argument("--fail-on-detect", action="store_true", help="exit code 1 if anything is Timestomped")
    a.set_defaults(func=cmd_analyze)

    i = sub.add_parser("inspect", help="show all timestamps and journal sessions of one file")
    inputs(i)
    i.add_argument("--entry", type=int)
    i.add_argument("--path", help="path suffix, e.g. Finance\\Q4_Salary_Sheet.xlsx")
    i.set_defaults(func=cmd_inspect)

    e = sub.add_parser("export", help="export $MFT / $J and MFTECmd-style CSVs from an image")
    e.add_argument("--image", required=True)
    e.add_argument("--offset", type=int, default=0)
    e.add_argument("--usn", help="also convert this $J file to CSV")
    e.add_argument("--out", required=True)
    e.set_defaults(func=cmd_export)

    n = sub.add_parser("info", help="volume information and hashes")
    n.add_argument("--image", required=True)
    n.add_argument("--offset", type=int, default=0)
    n.set_defaults(func=cmd_info)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
