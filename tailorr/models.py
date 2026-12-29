"""Общие модели результатов поиска и запроса."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class SearchQuery:
    q: str = ""
    categories: list[int] = field(default_factory=list)
    season: int | None = None
    episode: str = ""
    limit: int = 100
    offset: int = 0


@dataclass
class Release:
    indexer: str
    indexer_name: str
    tracker_id: str
    title: str
    guid: str
    details: str
    link: str
    size: int = 0
    seeders: int = 0
    peers: int = 0
    publish_date: str = ""
    categories: list[int] = field(default_factory=list)
    tracker_category: Any = 0
    category_desc: str = ""
    magnet: str = ""
    infohash: str = ""
    grabs: int = 0
    description: str = ""
    tracker_type: str = "public"

    def publish_ts(self) -> float:
        if not self.publish_date:
            return 0.0
        try:
            dt = datetime.fromisoformat(self.publish_date.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except Exception:
            return 0.0

    def primary_category(self) -> int:
        return self.categories[0] if self.categories else 8000
