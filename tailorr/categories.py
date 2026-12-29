"""Категории RuTracker/RuTor и сопоставление с Torznab."""

from __future__ import annotations

import json
import os
from typing import Iterable

_DATA = os.path.join(os.path.dirname(__file__), "data", "rutracker_categories.json")
with open(_DATA, "r", encoding="utf-8") as _fh:
    _RAW = json.load(_fh)

# tracker forum id -> (torznab id, название раздела)
RUTRACKER_CATEGORIES: dict[int, tuple[int, str]] = {
    int(k): (int(v[0]), str(v[1])) for k, v in _RAW.items()
}

# Категории rutor из /search/ (select name="category"). У rutor в выдаче нет
# колонки раздела, поэтому категория результата определяется тем запросом,
# которым он получен (см. indexers/rutor.py).
RUTOR_CATEGORIES: dict[int, tuple[str, list[int]]] = {
    0: ("Все разделы", [8000]),
    1: ("Зарубежные фильмы", [2000]),
    5: ("Наши фильмы", [2000]),
    12: ("Научно-популярные фильмы", [2000]),
    4: ("Зарубежные сериалы", [5000]),
    16: ("Наши сериалы", [5000]),
    6: ("Телевизор", [5000]),
    7: ("Мультипликация", [2000, 5070]),
    10: ("Аниме", [5070, 2000, 5000]),
    2: ("Музыка", [3000]),
    8: ("Игры", [4050]),
    9: ("Софт", [4000]),
    13: ("Спорт и Здоровье", [5060]),
    15: ("Юмор", [8000]),
    14: ("Хозяйство и Быт", [8000]),
    11: ("Книги", [7000]),
    3: ("Другое", [8000]),
    17: ("Иностранные релизы", [8000]),
}

# Человекочитаемые названия стандартных Torznab-категорий.
TORZNAB_NAMES: dict[int, str] = {
    2000: "Movies",
    2010: "Movies/Foreign",
    2020: "Movies/Other",
    2030: "Movies/SD",
    2040: "Movies/HD",
    2045: "Movies/UHD",
    2050: "Movies/BluRay",
    2060: "Movies/3D",
    2070: "Movies/DVD",
    2080: "Movies/WEB-DL",
    3000: "Audio",
    3010: "Audio/MP3",
    3020: "Audio/Video",
    3030: "Audio/Audiobook",
    3040: "Audio/Lossless",
    3050: "Audio/Other",
    3060: "Audio/Foreign",
    4000: "PC",
    4010: "PC/0day",
    4020: "PC/ISO",
    4030: "PC/Mac",
    4040: "PC/Mobile-Other",
    4050: "PC/Games",
    4060: "PC/Mobile-iOS",
    4070: "PC/Mobile-Android",
    5000: "TV",
    5010: "TV/WEB-DL",
    5020: "TV/Foreign",
    5030: "TV/SD",
    5040: "TV/HD",
    5045: "TV/UHD",
    5050: "TV/Other",
    5060: "TV/Sport",
    5070: "TV/Anime",
    5080: "TV/Documentary",
    7000: "Books",
    7010: "Books/Mags",
    7020: "Books/EBook",
    7030: "Books/Comics",
    7040: "Books/Technical",
    7050: "Books/Other",
    7060: "Books/Foreign",
    8000: "Other",
    8010: "Other/Misc",
    8020: "Other/Hashed",
}


def category_name(cat: int) -> str:
    return TORZNAB_NAMES.get(cat, f"Category {cat}")


def matches(requested: int, actual: int) -> bool:
    """Совпадает ли категория результата с запрошенной (с учётом родителей)."""
    if requested == actual:
        return True
    if requested % 1000 == 0 and actual // 1000 == requested // 1000:
        return True
    if actual % 1000 == 0 and requested // 1000 == actual // 1000:
        return True
    return False


def matches_any(requested: Iterable[int], actual_categories: Iterable[int]) -> bool:
    req = list(requested)
    if not req:
        return True
    return any(matches(r, a) for r in req for a in actual_categories)


def rutracker_ids_for(requested: Iterable[int]) -> list[int]:
    req = list(requested)
    if not req:
        return []
    out: list[int] = []
    for tid, (cat, _name) in RUTRACKER_CATEGORIES.items():
        if matches_any(req, [cat]):
            out.append(tid)
    return sorted(out)


def rutor_ids_for(requested: Iterable[int]) -> list[int]:
    req = list(requested)
    if not req:
        return []
    out: list[int] = []
    for rid, (_name, cats) in RUTOR_CATEGORIES.items():
        if rid == 0:
            continue
        if matches_any(req, cats):
            out.append(rid)
    return sorted(out)
