"""2.17: pages, period filter and CSV export, the same way for every report list (transfers, file checks, events,
quarantine). The body of a list stays a plain JSON array; the number of all matching rows is in ``X-Total-Count``."""

from __future__ import annotations

import csv
import io
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, Query
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy.orm import Query as Rows

PAGE_MAX = 500
CSV_MAX = 50_000


def like(text: str) -> str:
    """A LIKE pattern for typed text: % and _ in it are ordinary characters (use with ``escape="\\\\"``)."""
    t = text.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{t}%"


def moment(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"code": "BAD_PERIOD", "message": "تاریخ درست نیست."}) from exc
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


class Listing:
    """Query parameters every list takes."""

    def __init__(self, limit: int = Query(default=200, ge=1), offset: int = Query(default=0, ge=0),
                 since: str | None = None, until: str | None = None,
                 format: str = Query(default="json", pattern="^(json|csv)$")):
        self.limit, self.offset, self.csv = min(limit, PAGE_MAX), offset, format == "csv"
        self.since, self.until = moment(since), moment(until)

    def period(self, q: Rows[Any], column: Any) -> Rows[Any]:
        if self.since:
            q = q.filter(column >= self.since)
        if self.until:
            q = q.filter(column < self.until)
        return q

    def page(self, q: Rows[Any], response: Response) -> list[Any]:
        response.headers["X-Total-Count"] = str(q.order_by(None).count())
        return q.offset(self.offset).limit(self.limit).all()


def cell(v: Any) -> Any:
    """A name that starts like a formula stays text in Excel / LibreOffice."""
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).isoformat(timespec="seconds")
    return "'" + v if isinstance(v, str) and v.lstrip()[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def csv_file(name: str, header: list[str], rows: Iterable[Any], line: Callable[[Any], list[Any]]) -> PlainTextResponse:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow([cell(v) for v in line(r)])
    # the byte order mark makes Excel read Persian names as UTF-8
    return PlainTextResponse("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})
