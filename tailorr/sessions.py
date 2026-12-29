"""Хранилище сессий/профилей Chromium.

У сессии отдельный user-data-dir и метаданные (cookies/UA). Активный браузер
всегда один, поэтому при переключении сессий процесс Chromium перезапускается
с профилем нужной сессии.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .config import Config
from .logging_utils import Logger, sanitize_text
from .security import SESSION_ID_RE, ValidationError

DEFAULT_SESSION_ID = "_default"


class SessionError(Exception):
    pass


@dataclass
class SessionState:
    session_id: str
    profile_dir: str
    meta_path: str
    created_at: float
    last_used: float
    named: bool = True
    user_agent: str = ""
    cookies: list[dict] = field(default_factory=list)

    def to_meta(self) -> dict:
        return {
            "session_id": self.session_id,
            "created_at": self.created_at,
            "last_used": self.last_used,
            "named": self.named,
            "user_agent": self.user_agent,
            "cookies": self.cookies,
        }


class SessionStore:
    def __init__(self, config: Config, logger: Logger):
        self.config = config
        self.logger = logger
        self.root = config.profile_root
        self._lock = threading.RLock()
        self._sessions: dict[str, SessionState] = {}
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        self._load()

    def _load(self) -> None:
        try:
            entries = os.listdir(self.root)
        except OSError:
            return
        for session_id in entries:
            if session_id == DEFAULT_SESSION_ID and not self._is_valid_id(session_id):
                continue
            meta_path = os.path.join(self.root, session_id, "meta.json")
            if not os.path.isfile(meta_path):
                continue
            try:
                with open(meta_path, "r", encoding="utf-8") as fh:
                    meta = json.load(fh)
                state = SessionState(
                    session_id=session_id,
                    profile_dir=os.path.join(self.root, session_id),
                    meta_path=meta_path,
                    created_at=float(meta.get("created_at") or time.time()),
                    last_used=float(meta.get("last_used") or time.time()),
                    named=bool(meta.get("named", session_id != DEFAULT_SESSION_ID)),
                    user_agent=str(meta.get("user_agent") or ""),
                    cookies=list(meta.get("cookies") or []),
                )
                self._sessions[session_id] = state
            except Exception as exc:
                self.logger.warn("session_meta_skipped", session=session_id,
                                 error=sanitize_text(exc, 200))

    @staticmethod
    def _is_valid_id(session_id: str) -> bool:
        return session_id == DEFAULT_SESSION_ID or bool(SESSION_ID_RE.match(session_id))

    def _new_state(self, session_id: str, named: bool) -> SessionState:
        profile_dir = os.path.join(self.root, session_id)
        os.makedirs(profile_dir, mode=0o700, exist_ok=True)
        os.chmod(profile_dir, 0o700)
        state = SessionState(
            session_id=session_id,
            profile_dir=profile_dir,
            meta_path=os.path.join(profile_dir, "meta.json"),
            created_at=time.time(),
            last_used=time.time(),
            named=named,
        )
        self._write_meta(state)
        self._sessions[session_id] = state
        return state

    def _write_meta(self, state: SessionState) -> None:
        try:
            os.makedirs(state.profile_dir, mode=0o700, exist_ok=True)
            tmp = state.meta_path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state.to_meta(), fh, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, state.meta_path)
            try:
                os.chmod(state.meta_path, 0o600)
            except OSError:
                pass
        except OSError as exc:
            self.logger.warn("session_meta_write_failed", session=state.session_id,
                             error=sanitize_text(exc, 200))

    def create(self, session_id: str | None = None) -> tuple[SessionState, bool]:
        with self._lock:
            if session_id is None:
                session_id = uuid.uuid4().hex
            else:
                if not SESSION_ID_RE.match(session_id):
                    raise ValidationError("Invalid session id.")
                if session_id == DEFAULT_SESSION_ID:
                    raise ValidationError("Session id '_default' is reserved.")
            existing = self._sessions.get(session_id)
            if existing is not None:
                existing.last_used = time.time()
                self._write_meta(existing)
                return existing, False
            state = self._new_state(session_id, named=True)
            return state, True

    def get(self, session_id: str | None, *, create_default: bool = False) -> SessionState:
        with self._lock:
            sid = session_id or DEFAULT_SESSION_ID
            if sid == DEFAULT_SESSION_ID and create_default:
                state = self._sessions.get(sid)
                if state is None or not os.path.isdir(state.profile_dir):
                    state = self._new_state(sid, named=False)
                return state
            state = self._sessions.get(sid)
            if state is None or not os.path.isdir(state.profile_dir):
                raise SessionError(f"Session '{sid}' does not exist.")
            return state

    def touch(self, session_id: str) -> None:
        with self._lock:
            state = self._sessions.get(session_id)
            if state is not None:
                state.last_used = time.time()
                self._write_meta(state)

    def save(self, state: SessionState) -> None:
        with self._lock:
            self._sessions[state.session_id] = state
            self._write_meta(state)

    def invalidate_clearance(self, state: SessionState) -> None:
        with self._lock:
            state.cookies = [
                c for c in state.cookies if str(c.get("name", "")).lower() != "cf_clearance"
            ]
            self.save(state)

    def list_ids(self) -> list[str]:
        with self._lock:
            return sorted(
                sid for sid, st in self._sessions.items() if st.named and sid != DEFAULT_SESSION_ID
            )

    def destroy(self, session_id: str) -> bool:
        with self._lock:
            sid = session_id or DEFAULT_SESSION_ID
            state = self._sessions.pop(sid, None)
            if state is None:
                return False
            self._rmtree(state.profile_dir)
            return True

    def destroy_all_named(self) -> list[str]:
        removed: list[str] = []
        for sid in self.list_ids():
            if self.destroy(sid):
                removed.append(sid)
        return removed

    def expired(self, now: float | None = None) -> list[str]:
        if self.config.session_idle_s <= 0:
            return []
        now = now if now is not None else time.time()
        with self._lock:
            return [
                sid
                for sid, st in self._sessions.items()
                if now - st.last_used > self.config.session_idle_s
            ]

    def wipe_profile_dir(self, state: SessionState) -> None:
        """Удаляет user-data-dir (кэш/битые cookies), оставляя meta.json с login-cookies."""
        with self._lock:
            # meta.json лежит внутри profile_dir — сохраним его отдельно
            meta_data = state.to_meta()
            self._rmtree(state.profile_dir)
            os.makedirs(state.profile_dir, mode=0o700, exist_ok=True)
            os.chmod(state.profile_dir, 0o700)
            # перезаписываем актуальные метаданные (старый файл удалён вместе с каталогом)
            self._sessions[state.session_id] = state
            self._write_meta(state)
            _ = meta_data

    @staticmethod
    def _rmtree(path: str) -> None:
        shutil.rmtree(path, ignore_errors=True)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "session": sid,
                    "named": st.named,
                    "last_used": st.last_used,
                    "cookies": len(st.cookies),
                }
                for sid, st in sorted(self._sessions.items())
            ]
