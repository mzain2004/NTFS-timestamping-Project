"""Unit tests of checks C1-C5 on hand-made files and journals."""

from tsdetect import usn as U
from tsdetect.detector import analyse
from tsdetect.mft import MACB
from tsdetect.model import FileEntry
from tsdetect.timeutil import parse_timestamp as P

T_CREATE = P("2026-12-15 13:02:00.4567891")
T_STOMP = P("2026-12-15 13:41:00.1234567")
FORGED_WHOLE = P("2025-08-14 09:30:00")
FORGED_FRAC = P("2025-10-01 10:11:12.3456789")


def entry(n, si, fn, name="f.docx", parent=64):
    return FileEntry(entry=n, sequence=1, in_use=True, is_directory=False, name=name,
                     parent_entry=parent, size=100, si=MACB(*si), fn=MACB(*fn), path=f".\\{name}")


def created(n, t, name="f.docx", parent=64, copy=False):
    reasons = [U.FILE_CREATE, U.FILE_CREATE | U.DATA_EXTEND]
    if copy:
        reasons.append(U.FILE_CREATE | U.DATA_EXTEND | U.BASIC_INFO_CHANGE)
    reasons.append(reasons[-1] | U.CLOSE)
    return [U.UsnRecord(0, t + i * 10_000, n, 1, parent, 1, r, name) for i, r in enumerate(reasons)]


def stomped(n, t, name="f.docx"):
    return [U.UsnRecord(0, t, n, 1, 64, 1, U.BASIC_INFO_CHANGE, name),
            U.UsnRecord(0, t + 10_000, n, 1, 64, 1, U.BASIC_INFO_CHANGE | U.CLOSE, name)]


def renumber(records):
    for i, r in enumerate(records):
        r.usn = i * 96
    return records


def run(files, journal):
    return {r.file.entry: r for r in analyse(files, renumber(journal) if journal is not None else None).results}


def test_clean_file():
    f = entry(70, [T_CREATE] * 4, [T_CREATE] * 4)
    r = run([f], created(70, T_CREATE))[70]
    assert r.verdict == "Clean" and not r.findings and not r.baseline_flagged


def test_m1_powershell_style_caught_by_every_check():
    f = entry(70, [FORGED_WHOLE, FORGED_WHOLE, T_STOMP, FORGED_WHOLE], [T_CREATE] * 4)
    r = run([f], created(70, T_CREATE) + stomped(70, T_STOMP))[70]
    assert set(r.fired) >= {"C1", "C2", "C3", "C4"}
    assert r.verdict == "Timestomped" and r.baseline_flagged
    assert abs(r.recovered_created - T_CREATE) < 10_000_000


def test_m3_nonzero_subseconds_defeats_c2_only():
    f = entry(70, [FORGED_FRAC] * 4, [T_CREATE] * 4)
    r = run([f], created(70, T_CREATE) + stomped(70, T_STOMP))[70]
    assert "C2" not in r.fired and "C1" in r.fired and r.verdict == "Timestomped"


def test_m4_setmace_needs_the_journal():
    f = entry(70, [FORGED_FRAC] * 4, [FORGED_FRAC] * 4)
    with_j = run([f], created(70, T_CREATE))[70]
    without = run([f], None)[70]
    assert with_j.fired == ["C4"] and with_j.verdict == "Timestomped"
    assert not with_j.baseline_flagged
    assert without.verdict == "Clean"


def test_copy_with_old_modified_time_is_explained():
    src = P("2025-07-11 10:21:06")  # ZIP time: zero sub-seconds
    f = entry(70, [T_CREATE, src, T_CREATE, T_CREATE], [T_CREATE] * 4)
    r = run([f], created(70, T_CREATE, copy=True))[70]
    assert r.baseline_flagged  # MFTECmd uSecZeros false positive
    assert r.verdict == "Clean"
    assert r.findings[0].check == "C2" and r.findings[0].explained


def test_modified_before_creation_without_copy_is_strong():
    old = P("2025-01-01 10:00:00.5")
    f = entry(70, [T_CREATE, old, T_CREATE, T_CREATE], [T_CREATE] * 4)
    r = run([f], created(70, T_CREATE))[70]
    assert "C4" in r.fired and r.verdict == "Timestomped"


def test_attribute_change_alone_is_only_suspicious():
    f = entry(70, [T_CREATE] * 4, [T_CREATE] * 4)
    r = run([f], created(70, T_CREATE) + stomped(70, T_STOMP))[70]
    assert r.fired == ["C3"] and r.verdict == "Suspicious"


def test_filename_tunnelling_is_explained():
    old_birth = P("2026-12-03 06:20:07.1111111")
    t_tmp = P("2026-12-09 05:00:00.2222222")
    t_del = t_tmp + 10_000_000
    t_ren = t_del + 2_000_000
    f = entry(71, [old_birth, t_tmp, t_ren, t_ren], [old_birth, t_tmp, t_ren, t_ren], name="Budget.docx")
    journal = created(71, t_tmp, name="~WRL0001.tmp") + [
        U.UsnRecord(0, t_del, 60, 1, 64, 1, U.FILE_DELETE | U.CLOSE, "Budget.docx"),
        U.UsnRecord(0, t_ren, 71, 1, 64, 1, U.RENAME_OLD_NAME, "~WRL0001.tmp"),
        U.UsnRecord(0, t_ren + 1, 71, 1, 64, 1, U.RENAME_NEW_NAME, "Budget.docx"),
        U.UsnRecord(0, t_ren + 2, 71, 1, 64, 1, U.RENAME_NEW_NAME | U.CLOSE, "Budget.docx")]
    r = run([f], journal)[71]
    c4 = next(x for x in r.findings if x.check == "C4")
    assert c4.explained and "tunnelling" in c4.explanation
    assert r.verdict == "Clean"


def test_c5_entry_order():
    neighbours = [entry(n, [T_CREATE] * 4, [T_CREATE] * 4, name=f"n{n}") for n in range(60, 64)]
    f = entry(64, [FORGED_FRAC] * 4, [FORGED_FRAC] * 4)
    r = run(neighbours + [f], None)[64]
    assert r.fired == ["C5"] and r.verdict == "Suspicious"
