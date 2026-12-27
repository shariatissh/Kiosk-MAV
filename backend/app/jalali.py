"""Gregorian to Jalali (Iranian calendar) dates, for destination folder names and exports (2.17). Standard library
only; valid for the years the kiosk can meet (Jalali 1178 to 1633)."""

from __future__ import annotations

from datetime import date

_G = (0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)


def to_jalali(d: date) -> tuple[int, int, int]:
    gy, gm = d.year, d.month
    gy2 = gy + 1 if gm > 2 else gy
    days = 355666 + 365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100 + (gy2 + 399) // 400 + d.day + _G[gm - 1]
    jy = -1595 + 33 * (days // 12053)
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        return jy, 1 + days // 31, 1 + days % 31
    return jy, 7 + (days - 186) // 30, 1 + (days - 186) % 30


def jalali_str(d: date, sep: str = "-") -> str:
    y, m, day = to_jalali(d)
    return f"{y:04d}{sep}{m:02d}{sep}{day:02d}"
