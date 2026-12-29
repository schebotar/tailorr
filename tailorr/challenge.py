"""Работа с Cloudflare challenge/Turnstile через CDP.

Во время активного challenge не используется опрос DOM/заголовка через JS:
состояние читается через Target.* и события Network/Page, а виджет Turnstile
ищется в DOM (включая OOPIF/closed shadow root) один раз за попытку.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Any

from .cdp import CDPClient, CDPError, CDPTimeout


@dataclass
class AttachedTarget:
    target_id: str
    session_id: str
    target_type: str
    url: str
    title: str = ""
    frame_id: str | None = None


class TargetTracker:
    """Отслеживает OOPIF/iframe-таргеты, привязанные к странице."""

    def __init__(self, client: CDPClient):
        self.client = client
        self.attached: dict[str, AttachedTarget] = {}

    def enable(self) -> None:
        try:
            self.client.call(
                "Target.setAutoAttach",
                {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
                timeout=5,
            )
        except (CDPError, CDPTimeout):
            pass

    def process_events(self) -> None:
        while True:
            ev = self.client.pop_event(
                lambda e: e.get("method")
                in (
                    "Target.attachedToTarget",
                    "Target.detachedFromTarget",
                    "Target.targetInfoChanged",
                )
            )
            if ev is None:
                break
            method = ev.get("method")
            params = ev.get("params") or {}
            if method == "Target.attachedToTarget":
                session_id = params.get("sessionId")
                info = params.get("targetInfo") or {}
                target_id = info.get("targetId") or params.get("targetId")
                if not session_id or not target_id:
                    continue
                attached = AttachedTarget(
                    target_id=target_id,
                    session_id=session_id,
                    target_type=info.get("type", ""),
                    url=info.get("url", ""),
                    title=info.get("title", ""),
                )
                self.attached[target_id] = attached
                if attached.target_type in ("iframe", "page", "webview"):
                    # вложенные OOPIF (Turnstile часто двухуровневый)
                    try:
                        self.client.call(
                            "Target.setAutoAttach",
                            {
                                "autoAttach": True,
                                "waitForDebuggerOnStart": False,
                                "flatten": True,
                            },
                            timeout=2,
                            session_id=session_id,
                        )
                    except (CDPError, CDPTimeout):
                        pass
                if attached.target_type == "iframe":
                    try:
                        tree = self.client.call(
                            "Page.getFrameTree", timeout=2, session_id=session_id
                        )
                        attached.frame_id = (
                            (tree.get("frameTree") or {}).get("frame") or {}
                        ).get("id") or attached.target_id
                    except (CDPError, CDPTimeout):
                        attached.frame_id = attached.target_id
            elif method == "Target.detachedFromTarget":
                session_id = params.get("sessionId")
                target_id = params.get("targetId")
                if target_id and target_id in self.attached:
                    self.attached.pop(target_id, None)
                else:
                    for tid, item in list(self.attached.items()):
                        if item.session_id == session_id:
                            self.attached.pop(tid, None)
            elif method == "Target.targetInfoChanged":
                info = params.get("targetInfo") or {}
                target_id = info.get("targetId")
                if target_id in self.attached:
                    self.attached[target_id].url = info.get("url", self.attached[target_id].url)
                    self.attached[target_id].title = info.get(
                        "title", self.attached[target_id].title
                    )

    def iframe_targets(self) -> list[AttachedTarget]:
        return [t for t in self.attached.values() if t.target_type in ("iframe", "page", "webview")]

    def session_for_frame(self, frame_id: str) -> tuple[str | None, str | None]:
        for item in self.attached.values():
            if item.frame_id == frame_id:
                return item.session_id, item.target_id
        return None, None


def get_target_info(
    client: CDPClient, page_target_id: str | None = None
) -> dict[str, Any]:
    """Возвращает TargetInfo главной страницы через CDP Target.* (без JS)."""
    try:
        res = client.call("Target.getTargetInfo", timeout=3)
        info = res.get("targetInfo")
        if info:
            return info
    except (CDPError, CDPTimeout):
        pass
    try:
        res = client.call("Target.getTargets", timeout=3)
        infos = res.get("targetInfos") or []
        if page_target_id:
            for info in infos:
                if info.get("targetId") == page_target_id:
                    return info
        for info in infos:
            if info.get("type") == "page":
                return info
    except (CDPError, CDPTimeout):
        pass
    return {}


CHALLENGE_TITLES = (
    "just a moment",
    "attention required! | cloudflare",
    "проверка браузера",
    "checking your browser",
)


def is_challenge_state(
    main_response: dict[str, Any] | None,
    target_info: dict[str, Any],
    attached: list[AttachedTarget],
) -> bool:
    title = (target_info.get("title") or "").strip().lower()
    url = (target_info.get("url") or "").strip().lower()
    resp = main_response or {}
    resp_url = (resp.get("url") or "").lower()
    headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
    status = resp.get("status")

    if any(t in title for t in CHALLENGE_TITLES):
        return True
    if "challenge" in headers.get("cf-mitigated", "").lower():
        return True
    for u in (url, resp_url):
        if "/cdn-cgi/challenge-platform/" in u or "__cf_chl" in u:
            return True
        if "/cdn-cgi/challenge-platform/h/" in u:
            return True
    for target in attached:
        turl = (target.url or "").lower()
        if "challenges.cloudflare.com" in turl:
            return True
    if status in (403, 429, 503) and "cloudflare" in headers.get("server", "").lower():
        # Без cf-mitigated/title/iframe это скорее всего обычный 403 (например,
        # неверный логин/бан), а не challenge — не запускаем решалку вслепую.
        pass
    return False


# ---------------------------------------------------------------- DOM helpers

def _node_attr_map(node: dict) -> dict[str, str]:
    attrs = node.get("attributes") or []
    out: dict[str, str] = {}
    for i in range(0, len(attrs) - 1, 2):
        out[str(attrs[i]).lower()] = str(attrs[i + 1])
    return out


def walk_dom(node: dict):
    yield node
    for child in node.get("children") or []:
        yield from walk_dom(child)
    for shadow in node.get("shadowRoots") or []:
        yield from walk_dom(shadow)
    if node.get("contentDocument"):
        yield from walk_dom(node["contentDocument"])
    for pseudo in node.get("pseudoElements") or []:
        yield from walk_dom(pseudo)


def get_dom_root(client: CDPClient, session_id: str | None = None) -> dict | None:
    try:
        res = client.call(
            "DOM.getDocument", {"depth": -1, "pierce": True}, timeout=12, session_id=session_id
        )
        return res.get("root")
    except (CDPError, CDPTimeout):
        return None


_SKIP_TEXT_TAGS = {"script", "style", "noscript", "template", "head", "title", "meta", "link"}


def dom_text(node: dict, _skip: bool = False) -> str:
    """Видимый текст DOM-дерева без содержимого script/style."""
    name = str(node.get("nodeName") or "").lower()
    skip = _skip or name in _SKIP_TEXT_TAGS
    parts: list[str] = []
    if not skip and node.get("nodeType") == 3:
        val = str(node.get("nodeValue") or "").strip()
        if val:
            parts.append(val)
    for child in node.get("children") or []:
        parts.append(dom_text(child, skip))
    for shadow in node.get("shadowRoots") or []:
        parts.append(dom_text(shadow, skip))
    if node.get("contentDocument"):
        parts.append(dom_text(node["contentDocument"], skip))
    return " ".join(p for p in parts if p)


def get_box(client: CDPClient, node: dict, session_id: str | None = None) -> dict | None:
    params_list: list[dict] = []
    if node.get("nodeId"):
        params_list.append({"nodeId": node["nodeId"]})
    if node.get("backendNodeId"):
        params_list.append({"backendNodeId": node["backendNodeId"]})
    for params in params_list:
        try:
            res = client.call("DOM.getBoxModel", params, timeout=3, session_id=session_id)
            model = res.get("model") or {}
            quad = model.get("content") or model.get("border") or model.get("padding")
            if not quad or len(quad) < 8:
                continue
            xs = quad[0::2]
            ys = quad[1::2]
            x0, x1 = min(xs), max(xs)
            y0, y1 = min(ys), max(ys)
            if x1 - x0 < 1 or y1 - y0 < 1:
                continue
            return {
                "x": x0,
                "y": y0,
                "w": x1 - x0,
                "h": y1 - y0,
                "cx": (x0 + x1) / 2.0,
                "cy": (y0 + y1) / 2.0,
                "quad": quad,
            }
        except (CDPError, CDPTimeout):
            continue
    return None


def collect_frame_tree(client: CDPClient, tracker: TargetTracker) -> dict[str, str | None]:
    """frame_id -> parent_id для главной страницы и OOPIF."""
    parents: dict[str, str | None] = {}
    main_frame_id: str | None = None
    sessions: list[str | None] = [None]
    for item in tracker.attached.values():
        if item.session_id not in sessions:
            sessions.append(item.session_id)
    for session in sessions:
        try:
            res = client.call("Page.getFrameTree", timeout=3, session_id=session)
        except (CDPError, CDPTimeout):
            continue

        def visit(tree: dict, parent: str | None = None) -> None:
            nonlocal main_frame_id
            frame = tree.get("frame") or {}
            fid = frame.get("id")
            if not fid:
                return
            if session is None and main_frame_id is None:
                main_frame_id = fid
            parents[fid] = parent if parent is not None else frame.get("parentId")
            for child in tree.get("childFrames") or []:
                visit(child, fid)

        visit(res.get("frameTree") or {})

    if main_frame_id:
        # у корневой страницы parentId нет
        for fid, pid in list(parents.items()):
            if fid == main_frame_id:
                parents[fid] = None
    return parents


def resolve_frame_offset(
    client: CDPClient,
    tracker: TargetTracker,
    tracker_frame_id: str,
    main_frame_id: str | None,
) -> dict | None:
    """Глобальные координаты content-box OOPIF в viewport главной страницы."""
    parents = collect_frame_tree(client, tracker)
    chain: list[str] = []
    cur: str | None = tracker_frame_id
    seen: set[str] = set()
    while cur and cur != main_frame_id:
        if cur in seen:
            return None
        seen.add(cur)
        chain.append(cur)
        cur = parents.get(cur)
    if cur != main_frame_id:
        # frame tree мог не содержать нужный узел; пробуем один уровень от main
        if tracker_frame_id not in parents:
            return None
        chain = [tracker_frame_id]
    chain.reverse()  # от верхнего iframe к нижнему
    offset_x = 0.0
    offset_y = 0.0
    last_box: dict | None = None
    for child_frame in chain:
        parent_frame = parents.get(child_frame)
        if parent_frame is None:
            return None
        if parent_frame == main_frame_id:
            parent_session = None
        else:
            parent_session, _ = tracker.session_for_frame(parent_frame)
            if parent_session is None:
                return None
        try:
            owner = client.call(
                "DOM.getFrameOwner",
                {"frameId": child_frame},
                timeout=3,
                session_id=parent_session,
            )
        except (CDPError, CDPTimeout):
            return None
        node: dict[str, Any] = {}
        if owner.get("nodeId"):
            node["nodeId"] = owner["nodeId"]
        if owner.get("backendNodeId"):
            node["backendNodeId"] = owner["backendNodeId"]
        if not node:
            continue
        box = get_box(client, node, session_id=parent_session)
        if box is None:
            return None
        offset_x += box["x"]
        offset_y += box["y"]
        last_box = box
    if last_box is None:
        return None
    return {
        "x": offset_x,
        "y": offset_y,
        "w": last_box["w"],
        "h": last_box["h"],
    }


def _find_clickable_with_box(
    client: CDPClient, root: dict, session_id: str | None
) -> tuple[dict, dict] | None:
    candidates: list[tuple[int, dict]] = []
    for node in walk_dom(root):
        if node.get("nodeType") != 1:
            continue
        tag = str(node.get("nodeName") or "").lower()
        attrs = _node_attr_map(node)
        blob = " ".join(
            [
                attrs.get("id", ""),
                attrs.get("class", ""),
                attrs.get("name", ""),
                attrs.get("aria-label", ""),
                attrs.get("title", ""),
            ]
        ).lower()
        score = 0
        if tag == "input" and attrs.get("type", "").lower() == "checkbox":
            score = 100
        elif attrs.get("role", "").lower() == "checkbox":
            score = 90
        elif tag in ("label", "button") and (
            "checkbox" in blob
            or "turnstile" in blob
            or "verify" in blob
            or "human" in blob
            or "человек" in blob
        ):
            score = 85
        elif any(k in blob for k in ("checkbox", "cf-chl", "turnstile", "cb-lb", "verify")):
            score = 70
        elif tag in ("input", "button") and attrs.get("type", "").lower() in (
            "submit",
            "button",
            "checkbox",
        ):
            score = 60
        if score > 0:
            candidates.append((score, node))
    candidates.sort(key=lambda x: x[0], reverse=True)
    for _score, node in candidates:
        box = get_box(client, node, session_id=session_id)
        if box:
            return node, box
    return None


def _node_html(client: CDPClient, root: dict, session_id: str | None) -> str:
    node_id = root.get("nodeId")
    if node_id:
        try:
            res = client.call(
                "DOM.getOuterHTML", {"nodeId": node_id}, timeout=4, session_id=session_id
            )
            return str(res.get("outerHTML") or "")
        except (CDPError, CDPTimeout):
            pass
    return ""


VERIFYING_MARKERS = (
    "verifying you are human",
    "проверяем",
    "проверка вы человек",
    "checking your browser",
    "проверка браузера",
    "please wait",
    "подождите",
)
SUCCESS_MARKERS = (
    "success!",
    ">success<",
    "проверка пройдена",
    "проверено",
    "вы прошли проверку",
)


@dataclass
class WidgetState:
    present: bool = False
    verifying: bool = False
    success: bool = False
    click: tuple[float, float] | None = None
    source: str = ""


def find_turnstile_widget(
    client: CDPClient,
    tracker: TargetTracker,
    main_frame_id: str | None,
) -> WidgetState:
    """Один проход поиска виджета Turnstile (DOM + OOPIF) без JS."""
    tracker.process_events()
    state = WidgetState()

    # 1. Главная страница: ищем iframe виджета (включая shadow root)
    page_root = get_dom_root(client)
    page_iframes: list[tuple[dict, dict, dict]] = []
    page_text = ""
    if page_root is not None:
        page_text = dom_text(page_root).lower()
        for node in walk_dom(page_root):
            if node.get("nodeType") != 1:
                continue
            tag = str(node.get("nodeName") or "").lower()
            if tag != "iframe":
                continue
            attrs = _node_attr_map(node)
            blob = " ".join(
                [
                    attrs.get("src", ""),
                    attrs.get("id", ""),
                    attrs.get("title", ""),
                    attrs.get("name", ""),
                ]
            ).lower()
            if "challenges.cloudflare.com" in blob or "cf-chl" in blob or "turnstile" in blob:
                box = get_box(client, node)
                if box:
                    page_iframes.append((node, attrs, box))

    # 2. OOPIF-сессии iframe
    oopif_found = False
    for target in tracker.attached.values():
        turl = (target.url or "").lower()
        if target.target_type != "iframe":
            continue
        if "challenges.cloudflare.com" not in turl and "challenge-platform" not in turl:
            continue
        oopif_found = True
        state.present = True
        frame_id = target.frame_id or target.target_id
        offset = resolve_frame_offset(client, tracker, frame_id, main_frame_id)
        if offset is None:
            # сопоставим OOPIF с iframe на странице по src
            for _node, attrs, box in page_iframes:
                if attrs.get("src", "").lower() == turl:
                    offset = box
                    break
        child_root = get_dom_root(client, target.session_id)
        if child_root is not None:
            text = dom_text(child_root).lower()
            if any(m in text for m in SUCCESS_MARKERS):
                state.success = True
            if any(m in text for m in VERIFYING_MARKERS):
                state.verifying = True
            found = _find_clickable_with_box(client, child_root, target.session_id)
        else:
            found = None
        if found and offset:
            _node, box = found
            click = (offset["x"] + box["cx"], offset["y"] + box["cy"])
            if state.click is None:
                state.click = click
                state.source = "oopif-element"
        elif offset and state.click is None:
            # запасной вариант: чекбокс Turnstile слева в виджете 300x65
            w = offset.get("w", 300.0)
            h = offset.get("h", 65.0)
            click = (offset["x"] + min(24.0, max(14.0, w * 0.08)), offset["y"] + h / 2.0)
            state.click = click
            state.source = "oopif-region"

    # 3. Если OOPIF не поймали, но iframe есть в DOM главной страницы
    if not oopif_found and page_iframes:
        _node, _attrs, box = page_iframes[0]
        state.present = True
        if state.click is None:
            state.click = (
                box["x"] + min(24.0, max(14.0, box["w"] * 0.08)),
                box["y"] + box["h"] / 2.0,
            )
            state.source = "page-iframe-region"

    if any(m in page_text for m in VERIFYING_MARKERS):
        state.verifying = True
    if not state.present and (
        "verify you are human" in page_text or "подтвердите, что вы человек" in page_text
    ):
        state.present = True
    return state


def human_click(
    client: CDPClient,
    x: float,
    y: float,
    screen_w: int = 1920,
    screen_h: int = 1080,
    session_id: str | None = None,
) -> None:
    """Плавное движение мыши по кривой Безье + нажатие/отпускание."""
    rng = random.Random()
    start_x = max(5.0, min(screen_w - 5.0, x - rng.uniform(80, 260)))
    start_y = max(5.0, min(screen_h - 5.0, y + rng.uniform(-140, 140)))
    ctrl1_x = start_x + (x - start_x) * rng.uniform(0.25, 0.45) + rng.uniform(-30, 30)
    ctrl1_y = start_y + (y - start_y) * rng.uniform(0.05, 0.30) + rng.uniform(-30, 30)
    ctrl2_x = start_x + (x - start_x) * rng.uniform(0.65, 0.85) + rng.uniform(-20, 20)
    ctrl2_y = start_y + (y - start_y) * rng.uniform(0.70, 0.95) + rng.uniform(-20, 20)
    steps = rng.randint(18, 30)
    for i in range(steps + 1):
        t = i / steps
        mt = 1.0 - t
        px = (
            mt**3 * start_x
            + 3 * mt**2 * t * ctrl1_x
            + 3 * mt * t**2 * ctrl2_x
            + t**3 * x
        )
        py = (
            mt**3 * start_y
            + 3 * mt**2 * t * ctrl1_y
            + 3 * mt * t**2 * ctrl2_y
            + t**3 * y
        )
        try:
            client.call(
                "Input.dispatchMouseEvent",
                {
                    "type": "mouseMoved",
                    "x": round(px, 2),
                    "y": round(py, 2),
                    "button": "none",
                    "pointerType": "mouse",
                },
                timeout=2,
                session_id=session_id,
            )
        except (CDPError, CDPTimeout):
            pass
        time.sleep(rng.uniform(0.012, 0.032))
    time.sleep(rng.uniform(0.08, 0.18))
    try:
        client.call(
            "Input.dispatchMouseEvent",
            {
                "type": "mousePressed",
                "x": round(x, 2),
                "y": round(y, 2),
                "button": "left",
                "buttons": 1,
                "clickCount": 1,
                "pointerType": "mouse",
            },
            timeout=2,
            session_id=session_id,
        )
        time.sleep(rng.uniform(0.07, 0.16))
        client.call(
            "Input.dispatchMouseEvent",
            {
                "type": "mouseReleased",
                "x": round(x, 2),
                "y": round(y, 2),
                "button": "left",
                "buttons": 0,
                "clickCount": 1,
                "pointerType": "mouse",
            },
            timeout=2,
            session_id=session_id,
        )
    except (CDPError, CDPTimeout):
        pass
