import struct

from tsdetect.image import NTFSImage
from tsdetect.mft import (MACB, apply_fixups, decode_runs, parse_record, remove_fixups,
                          set_fn_times, set_si_times)


def test_decode_runs_including_sparse_and_negative_offsets():
    # run 1: 0x10 clusters at LCN 0x1000; run 2: 8 sparse clusters; run 3: 4 clusters at -0x100 relative
    data = bytes([0x21, 0x10, 0x00, 0x10, 0x01, 0x08, 0x21, 0x04, 0x00, 0xFF, 0x00])
    assert decode_runs(data, 0) == [(0x1000, 0x10), (None, 8), (0x0F00, 4)]


def test_parse_record_from_image(image_path):
    with NTFSImage(image_path) as img:
        assert img.volume_label() == "EVIDENCE_USB"
        recs = {r.entry: r for r in img.records()}
    assert recs[0].name == "$MFT"
    assert recs[5].name == "." and recs[5].is_directory
    salary = next(r for r in recs.values() if r.name == "Q4_Salary_Sheet.xlsx")
    assert salary.in_use and salary.si is not None and salary.fn is not None


def test_fixup_round_trip_and_timestamp_write(image_path):
    with NTFSImage(image_path) as img:
        raw = img.read_at(img.record_offset(0), img.boot.record_size)
    fixed = apply_fixups(raw)
    again = apply_fixups(remove_fixups(fixed))
    usa_ofs, usa_count = struct.unpack_from("<HH", raw, 4)
    end = usa_ofs + 2 * usa_count  # the array itself legitimately changes
    assert again[:usa_ofs] == fixed[:usa_ofs] and again[end:] == fixed[end:]
    new = MACB(1, 2, 3, 4)
    patched = set_fn_times(set_si_times(raw, new), new)
    rec = parse_record(patched)
    assert rec.si.as_tuple() == (1, 2, 3, 4)
    assert all(fn.times.as_tuple() == (1, 2, 3, 4) for fn in rec.file_names)
    # update sequence number changed, as NTFS does on every write
    usa = struct.unpack_from("<H", raw, 4)[0]
    assert patched[usa:usa + 2] != raw[usa:usa + 2]


def test_non_file_record_is_ignored():
    assert parse_record(b"\0" * 1024) is None
