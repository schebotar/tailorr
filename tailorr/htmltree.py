"""Минимальное HTML-дерево на стандартном html.parser (без внешних зависимостей).

Нужно только для разбора страниц RuTracker/RuTor: поиск элементов по тегу,
классу и атрибутам, извлечение текста и атрибутов.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Iterator

VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}


@dataclass
class Element:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list["Element | str"] = field(default_factory=list)
    parent: "Element | None" = None

    def classes(self) -> set[str]:
        return set((self.attrs.get("class") or "").split())

    def get(self, name: str, default: str = "") -> str:
        return self.attrs.get(name, default)

    def text(self, sep: str = " ") -> str:
        parts: list[str] = []

        def walk(node: "Element | str") -> None:
            if isinstance(node, str):
                parts.append(node)
                return
            if node.tag in ("script", "style"):
                return
            for child in node.children:
                walk(child)

        walk(self)
        return " ".join(" ".join(parts).split())

    def iter(self) -> Iterator["Element"]:
        yield self
        for child in self.children:
            if isinstance(child, Element):
                yield from child.iter()

    def find_all(
        self,
        tag: str | None = None,
        cls: str | None = None,
        attrs: dict[str, str] | None = None,
        contains: str | None = None,
    ) -> list["Element"]:
        out: list[Element] = []
        for el in self.iter():
            if el is self:
                continue
            if tag and el.tag != tag:
                continue
            if cls and cls not in el.classes():
                continue
            if attrs:
                if any(el.attrs.get(k) != v for k, v in attrs.items()):
                    continue
            if contains:
                if contains not in el.text():
                    continue
            out.append(el)
        return out

    def find(
        self,
        tag: str | None = None,
        cls: str | None = None,
        attrs: dict[str, str] | None = None,
        contains: str | None = None,
    ) -> "Element | None":
        for el in self.find_all(tag=tag, cls=cls, attrs=attrs, contains=contains):
            return el
        return None


class _TreeBuilder(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Element("#root")
        self.stack: list[Element] = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        el = Element(tag, attr_map, parent=self.stack[-1])
        self.stack[-1].children.append(el)
        if tag not in VOID_TAGS:
            self.stack.append(el)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        el = Element(tag, attr_map, parent=self.stack[-1])
        self.stack[-1].children.append(el)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return
        # незакрытый/лишний закрывающий тег — игнорируем

    def handle_data(self, data: str) -> None:
        if data:
            self.stack[-1].children.append(data)


def parse_html(html: str) -> Element:
    builder = _TreeBuilder()
    try:
        builder.feed(html or "")
        builder.close()
    except Exception:
        # HTMLParser терпим к битой разметке; сюда попадаем только при
        # неожиданной ошибке — отдаём то, что успели разобрать.
        pass
    return builder.root
