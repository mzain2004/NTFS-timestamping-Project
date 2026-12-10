import struct

from tsdetect import usn as U


def test_v2_round_trip():
    raw = U.build_record(4096, 133_000_000_000_000_000, 113, 1, 64, 1,
                         U.FILE_CREATE | U.DATA_EXTEND | U.CLOSE, "Q4_Salary_Sheet.xlsx")
    assert len(raw) % 8 == 0
    (rec,) = U.parse_journal(b"\0" * 64 + raw + b"\0" * 32)
    assert (rec.usn, rec.entry, rec.sequence, rec.parent_entry) == (4096, 113, 1, 64)
    assert rec.name == "Q4_Salary_Sheet.xlsx"
    assert rec.reason_text == "DataExtend|FileCreate|Close"


def test_v3_record():
    name = "a.txt".encode("utf-16-le")
    body = struct.pack("<IHH", 0, 3, 0) + (7 | (2 << 48)).to_bytes(16, "little") + (5).to_bytes(16, "little")
    body += struct.pack("<qqIIIIHH", 99, 1000, U.BASIC_INFO_CHANGE, 0, 0, 0x20, len(name), 76) + name
    body = body.ljust((len(body) + 7) & ~7, b"\0")
    body = struct.pack("<I", len(body)) + body[4:]
    (rec,) = U.parse_journal(body)
    assert (rec.major, rec.entry, rec.sequence, rec.name) == (3, 7, 2, "a.txt")


def test_reason_text_parsing():
    assert U.parse_reason_text("FileCreate|DataExtend|Close") == U.FILE_CREATE | U.DATA_EXTEND | U.CLOSE


def test_sessions_and_lone_basic_info_change():
    recs = []
    usn = 0
    for t, reason in [(1, U.FILE_CREATE), (2, U.FILE_CREATE | U.DATA_EXTEND),
                      (3, U.FILE_CREATE | U.DATA_EXTEND | U.CLOSE),
                      (10, U.BASIC_INFO_CHANGE), (11, U.BASIC_INFO_CHANGE | U.CLOSE)]:
        recs.append(U.UsnRecord(usn, t, 70, 1, 5, 5, reason, "x.docx"))
        usn += 100
    sessions = U.group_sessions(recs)[(70, 1)]
    assert len(sessions) == 2
    assert sessions[0].is_create and not sessions[0].lone_basic_info_change
    assert sessions[1].lone_basic_info_change
