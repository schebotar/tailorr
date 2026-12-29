"""Общие вещи индексеров."""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from typing import Any
from urllib.parse import urlencode

from ..models import Release, SearchQuery

MSK = timezone(timedelta(hours=3))


class IndexerError(Exception):
    pass


def rfc2822(dt: datetime) -> str:
    return format_datetime(dt.astimezone(timezone.utc))


def parse_iso_to_rfc(iso: str) -> str:
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return rfc2822(dt)
    except Exception:
        return rfc2822(datetime.now(timezone.utc))


def make_download_url(
    public_base_url: str, api_key: str, indexer: str, identifier: str, filename: str = ""
) -> str:
    base = (public_base_url or "").rstrip("/")
    params: dict[str, str] = {"apikey": api_key, "id": identifier}
    if filename:
        params["file"] = filename
    return f"{base}/api/v2.0/indexers/{indexer}/download?{urlencode(params)}"


def parse_bytes_human(text: str) -> int:
    m = re.search(r"([\d\s\u00a0]+(?:[.,]\d+)?)\s*(B|KB|MB|GB|TB|KiB|MiB|GiB|TiB)", text, re.I)
    if not m:
        return 0
    num = float(m.group(1).replace("\u00a0", "").replace(" ", "").replace(",", "."))
    unit = m.group(2).lower()
    mult = {
        "b": 1,
        "kb": 1024,
        "kib": 1024,
        "mb": 1024 ** 2,
        "mib": 1024 ** 2,
        "gb": 1024 ** 3,
        "gib": 1024 ** 3,
        "tb": 1024 ** 4,
        "tib": 1024 ** 4,
    }.get(unit, 1)
    return int(num * mult)


def extract_infohash(magnet: str) -> str:
    m = re.search(r"urn:btih:([0-9a-fA-F]{32,40})", magnet or "")
    return m.group(1).lower() if m else ""


def release_json(r: Release) -> dict[str, Any]:
    """Формат элемента Results для Jackett-совместимого API Lampa."""
    categories = r.categories or [r.primary_category()]
    category: list[Any] = [categories[0], r.tracker_category]
    for extra in categories[1:]:
        if extra not in category:
            category.append(extra)
    peers_json = max(0, int(r.peers) - int(r.seeders)) if r.indexer == "rutor" else int(r.peers)
    return {
        "FirstSeen": "0001-01-01T00:00:00",
        "Tracker": r.indexer_name,
        "TrackerId": r.indexer,
        "TrackerType": r.tracker_type,
        "CategoryDesc": r.category_desc or "",
        "Title": r.title,
        "Guid": r.guid,
        "Link": r.link,
        "Details": r.details,
        "PublishDate": r.publish_date,
        "Category": category,
        "Size": int(r.size),
        "Files": None,
        "Grabs": int(r.grabs),
        "Description": r.description,
        "Seeders": int(r.seeders),
        "Peers": peers_json,
        "InfoHash": r.infohash or None,
        "MagnetUri": r.magnet or None,
        "MinimumRatio": 1.0,
        "MinimumSeedTime": 0,
        "DownloadVolumeFactor": 1.0,
        "UploadVolumeFactor": 1.0,
    }
