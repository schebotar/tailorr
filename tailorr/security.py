"""Валидация входных данных API и защита от SSRF/утечек."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

FORBIDDEN_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "cookie",
    "proxy-authorization",
    "proxy-connection",
    "upgrade",
}


class ValidationError(ValueError):
    """Ошибка входных данных — API отвечает HTTP 400."""


def sanitize_url_for_log(url: str) -> str:
    """URL без query/fragment/userinfo — чтобы не писать в лог параметры/пароли."""
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        path = p.path or "/"
        if len(path) > 120:
            path = path[:120] + "…"
        return f"{p.scheme}://{host}{path}"
    except Exception:
        return "<url>"


def validate_target_url(url: object, allowed_hosts: list[str]) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("Request parameter 'url' is mandatory.")
    raw = url.strip()
    if any(ch.isspace() or ord(ch) < 0x20 for ch in raw):
        raise ValidationError("Invalid URL: contains whitespace/control characters.")
    try:
        parts = urlsplit(raw)
    except Exception as exc:
        raise ValidationError(f"Invalid URL: {exc}") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise ValidationError("Invalid URL scheme: only http/https are allowed.")
    if parts.username is not None or parts.password is not None:
        raise ValidationError("Invalid URL: credentials in URL are not allowed.")
    if not parts.hostname:
        raise ValidationError("Invalid URL: host is missing.")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValidationError(f"Invalid URL port: {exc}") from exc
    if port is not None and port not in (80, 443):
        raise ValidationError("Invalid URL port: only 80/443 are allowed.")
    host = parts.hostname.rstrip(".").lower()
    if not _host_allowed(host, allowed_hosts):
        raise ValidationError(f"Host is not allowed: {host}")
    # нормализуем схему/хост, query оставляем как есть
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, parts.fragment))


def _host_allowed(host: str, allowed_hosts: list[str]) -> bool:
    for allowed in allowed_hosts:
        a = allowed.strip().lower().rstrip(".")
        if not a:
            continue
        if host == a or host.endswith("." + a):
            return True
    return False


def validate_session_id(session_id: object, *, allow_empty: bool = False) -> str | None:
    if session_id is None:
        return None
    if not isinstance(session_id, str):
        raise ValidationError("Request parameter 'session' must be a string.")
    s = session_id.strip()
    if s == "":
        if allow_empty:
            return None
        raise ValidationError("Request parameter 'session' must not be empty.")
    if not SESSION_ID_RE.match(s):
        raise ValidationError("Invalid session id: use 1-64 chars [A-Za-z0-9_.-].")
    return s


def validate_headers(headers: object) -> dict[str, str]:
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise ValidationError("Request parameter 'headers' must be an object of string values.")
    result: dict[str, str] = {}
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValidationError("Request parameter 'headers' must be an object of string values.")
        name = key.strip()
        if not name or any(ord(c) < 0x20 for c in name) or ":" in name:
            raise ValidationError(f"Invalid header name: {key!r}")
        lower = name.lower()
        if lower in FORBIDDEN_HEADERS:
            raise ValidationError(
                f"Header '{name}' is not supported; use the dedicated request field."
            )
        result[name] = value
    return result


def validate_cookies(cookies: object, default_domain: str | None = None) -> list[dict]:
    """Приводит cookies из запроса к формату CDP Network.setCookies."""
    if cookies is None:
        return []
    out: list[dict] = []
    if isinstance(cookies, str):
        # строка вида "a=b; c=d" — domain задаём по целевому URL
        for chunk in cookies.split(";"):
            if "=" not in chunk:
                continue
            name, value = chunk.split("=", 1)
            name = name.strip()
            if not name:
                continue
            c: dict = {"name": name, "value": value.strip(), "path": "/"}
            if default_domain:
                c["domain"] = default_domain
            out.append(c)
        return out
    if isinstance(cookies, dict):
        cookies = [cookies]
    if not isinstance(cookies, list):
        raise ValidationError("Request parameter 'cookies' must be a list of cookie objects.")
    for item in cookies:
        if not isinstance(item, dict):
            raise ValidationError("Each cookie must be an object.")
        name = item.get("name")
        value = item.get("value")
        if not isinstance(name, str) or not name:
            raise ValidationError("Cookie object must have non-empty string 'name'.")
        if value is None:
            value = ""
        if not isinstance(value, (str, int, float)):
            raise ValidationError("Cookie value must be a string.")
        c = {"name": name, "value": str(value), "path": str(item.get("path") or "/")}
        domain = item.get("domain") or default_domain
        if domain:
            c["domain"] = str(domain)
        if item.get("url"):
            c["url"] = str(item["url"])
            c.pop("domain", None)
        if "secure" in item:
            c["secure"] = bool(item["secure"])
        if "httpOnly" in item:
            c["httpOnly"] = bool(item["httpOnly"])
        expires = item.get("expires")
        if expires is not None:
            try:
                exp = float(expires)
                if exp > 0:
                    c["expires"] = exp
            except (TypeError, ValueError):
                raise ValidationError("Cookie 'expires' must be a number.")
        same_site = item.get("sameSite")
        if same_site is not None:
            norm = str(same_site).strip().capitalize()
            if norm not in ("None", "Lax", "Strict"):
                raise ValidationError("Cookie 'sameSite' must be None/Lax/Strict.")
            c["sameSite"] = norm
        out.append(c)
    return out


def parse_post_data(post_data: object) -> list[tuple[str, str]]:
    """Разбирает application/x-www-form-urlencoded тело FlareSolverr."""
    if post_data is None:
        raise ValidationError("Request parameter 'postData' is mandatory in 'request.post' command.")
    if isinstance(post_data, dict):
        return [(str(k), "" if v is None else str(v)) for k, v in post_data.items()]
    if not isinstance(post_data, str):
        raise ValidationError("Request parameter 'postData' must be a string.")
    raw = post_data
    if raw.startswith("?"):
        raw = raw[1:]
    pairs = parse_qsl(raw, keep_blank_values=True)
    return [(str(k), str(v)) for k, v in pairs if str(k) != "submit"]


def build_post_form_expression(action_url: str, fields: list[tuple[str, str]]) -> str:
    """JS-выражение, которое создаёт и отправляет POST-форму на текущей странице."""
    import json

    action_json = json.dumps(action_url, ensure_ascii=False)
    fields_json = json.dumps(fields, ensure_ascii=False)
    return f"""(function() {{
      var action = {action_json};
      var fields = {fields_json};
      var form = document.createElement('form');
      form.setAttribute('method', 'POST');
      form.setAttribute('action', action);
      form.style.display = 'none';
      for (var i = 0; i < fields.length; i++) {{
        var input = document.createElement('input');
        input.setAttribute('type', 'hidden');
        input.setAttribute('name', fields[i][0]);
        input.setAttribute('value', fields[i][1]);
        form.appendChild(input);
      }}
      if (!document.body) {{
        document.documentElement.appendChild(form);
      }} else {{
        document.body.appendChild(form);
      }}
      form.submit();
      return 'submitted';
    }})()"""
