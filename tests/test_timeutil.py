from datetime import datetime, timezone

from tsdetect.timeutil import (datetime_to_filetime, filetime_to_datetime, format_filetime,
                               parse_timestamp, subsecond_ticks)


def test_known_epoch_value():
    # 1970-01-01 is 116444736000000000 ticks after 1601-01-01
    assert datetime_to_filetime(datetime(1970, 1, 1, tzinfo=timezone.utc)) == 116444736000000000


def test_round_trip_keeps_seven_digits():
    text = "2026-12-15 18:02:00.1234567"
    ft = parse_timestamp(text)
    assert format_filetime(ft) == text
    assert subsecond_ticks(ft) == 1234567


def test_timezone_display_offset():
    ft = parse_timestamp("2026-12-15 13:00:00.0000000")
    assert format_filetime(ft, 300) == "2026-12-15 18:00:00.0000000"


def test_filetime_to_datetime():
    dt = filetime_to_datetime(parse_timestamp("2025-08-14 09:30:00"))
    assert dt == datetime(2025, 8, 14, 9, 30, tzinfo=timezone.utc)
    assert filetime_to_datetime(0) is None
