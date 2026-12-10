"""Conversions between Windows FILETIME values and Python datetimes.

A FILETIME is a 64-bit count of 100-nanosecond intervals ("ticks") since
1601-01-01 00:00:00 UTC. NTFS stores every timestamp in this format, which is
why sub-second precision (7 decimal digits) is available to examiners.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)
TICKS_PER_SECOND = 10_000_000
TICKS_PER_DAY = TICKS_PER_SECOND * 86_400


def filetime_to_datetime(ft: int) -> datetime | None:
    """Convert a FILETIME to an aware UTC datetime (microsecond precision)."""
    if not ft:
        return None
    try:
        return EPOCH_1601 + timedelta(microseconds=ft // 10)
    except OverflowError:
        return None


def datetime_to_filetime(dt: datetime, extra_ticks: int = 0) -> int:
    """Convert an aware datetime to FILETIME. ``extra_ticks`` adds 0-9 ticks
    of precision below one microsecond, which datetime cannot hold."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = dt - EPOCH_1601
    us = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
    return us * 10 + extra_ticks


def parse_timestamp(text: str) -> int | None:
    """Parse ``YYYY-MM-DD HH:MM:SS[.fffffff]`` (UTC, MFTECmd style) to FILETIME."""
    text = (text or "").strip().replace("T", " ").rstrip("Z")
    if not text:
        return None
    if "+" in text[10:]:
        text = text[: 10 + text[10:].index("+")]
    if "." in text:
        base, frac = text.split(".", 1)
    else:
        base, frac = text, ""
    dt = datetime.strptime(base, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    frac = (frac + "0000000")[:7]
    return datetime_to_filetime(dt) + int(frac)


def format_filetime(ft: int | None, tz_offset_minutes: int = 0) -> str:
    """Format FILETIME as ``YYYY-MM-DD HH:MM:SS.fffffff`` keeping all 7 digits."""
    if not ft:
        return ""
    ft += tz_offset_minutes * 60 * TICKS_PER_SECOND
    seconds, frac = divmod(ft, TICKS_PER_SECOND)
    dt = EPOCH_1601 + timedelta(seconds=seconds)
    return f"{dt:%Y-%m-%d %H:%M:%S}.{frac:07d}"


def subsecond_ticks(ft: int | None) -> int:
    """Return the fractional-second part of a FILETIME, in ticks."""
    return (ft or 0) % TICKS_PER_SECOND


def human_delta(ticks: int) -> str:
    """Readable size of a difference between two FILETIMEs."""
    sign = "-" if ticks < 0 else ""
    s = abs(ticks) / TICKS_PER_SECOND
    if s < 60:
        return f"{sign}{s:.1f}s"
    if s < 3600:
        return f"{sign}{s / 60:.1f}m"
    if s < 86_400:
        return f"{sign}{s / 3600:.1f}h"
    return f"{sign}{s / 86_400:.1f}d"
