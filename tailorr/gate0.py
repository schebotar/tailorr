"""Gate 0: проверка браузера/WebGL/Turnstile на тестовой странице Cloudflare.

Запуск внутри контейнера/на сервере (нужны Xvfb, Chromium, WARP):
    python3 -m tailorr.gate0 --runs 3
    python3 -m tailorr.gate0 --fingerprint-only

Печатает JSON-отчёт (без cookies/паролей). Возвращает 0, если все прогоны
прошли без признаков spoofed/blocked/вечного challenge.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from typing import Any

from .browser import ChromiumProcess, XvfbManager, parse_screen
from .cdp import CDPError, CDPTimeout
from .challenge import find_turnstile_widget, human_click
from .config import Config
from .logging_utils import Logger, sanitize_text
from .proxy import EgressChecker, LocalProxyBridge, ProxyError

FINGERPRINT_JS = r"""
(async () => {
  const out = {};
  out.userAgent = navigator.userAgent;
  out.webdriver = navigator.webdriver;
  out.platform = navigator.platform;
  out.language = navigator.language;
  out.languages = navigator.languages;
  out.hardwareConcurrency = navigator.hardwareConcurrency;
  out.deviceMemory = (typeof navigator.deviceMemory === 'undefined') ? null : navigator.deviceMemory;
  out.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  out.locale = Intl.DateTimeFormat().resolvedOptions().locale;
  out.screen = {width: screen.width, height: screen.height, availWidth: screen.availWidth,
                 availHeight: screen.availHeight, colorDepth: screen.colorDepth, pixelDepth: screen.pixelDepth};
  out.inner = {width: window.innerWidth, height: window.innerHeight, dpr: window.devicePixelRatio};
  out.touchPoints = navigator.maxTouchPoints;
  out.webgpu = !!navigator.gpu;
  out.pdfViewerEnabled = navigator.pdfViewerEnabled;

  let gl = null, glError = null;
  try {
    const c = document.createElement('canvas');
    c.width = 256; c.height = 128;
    gl = c.getContext('webgl') || c.getContext('experimental-webgl');
    if (!gl) glError = 'no webgl context';
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      out.webgl = {
        version: gl.getParameter(gl.VERSION),
        shadingLanguageVersion: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
        vendor: gl.getParameter(gl.VENDOR),
        renderer: gl.getParameter(gl.RENDERER),
        unmaskedVendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : null,
        unmaskedRenderer: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null,
        maxTextureSize: gl.getParameter(gl.MAX_TEXTURE_SIZE),
        maxViewportDims: Array.from(gl.getParameter(gl.MAX_VIEWPORT_DIMS) || []),
        extensions: (gl.getSupportedExtensions() || []).length,
      };
      gl.clearColor(0.2, 0.4, 0.6, 1.0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      const px = new Uint8Array(4);
      gl.readPixels(10, 10, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
      out.webgl.readPixels = Array.from(px);
    }
  } catch (e) {
    glError = String(e);
  }
  out.webglError = glError;

  try {
    const c2 = document.createElement('canvas');
    c2.width = 220; c2.height = 60;
    const ctx = c2.getContext('2d');
    ctx.font = '20px sans-serif';
    ctx.fillStyle = '#f60';
    ctx.fillRect(0, 0, 220, 60);
    ctx.fillStyle = '#069';
    ctx.fillText('tailorr canvas 123', 8, 38);
    const data = ctx.getImageData(0, 0, 220, 60).data;
    let sum = 0;
    for (let i = 0; i < data.length; i += 17) sum = (sum * 31 + data[i]) >>> 0;
    out.canvas2dHash = sum;
    out.canvas2d = c2.toDataURL('image/png').length;
  } catch (e) {
    out.canvas2dError = String(e);
  }

  out.webrtc = {candidates: []};
  try {
    const pc = new RTCPeerConnection({iceServers: []});
    pc.createDataChannel('probe');
    const candidates = [];
    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        const c = ev.candidate.candidate || '';
        const typ = (c.match(/ typ (\w+)/) || [])[1] || 'unknown';
        const proto = (c.match(/ (udp|tcp) /) || [])[1] || 'unknown';
        candidates.push({type: typ, protocol: proto});
      }
    };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await new Promise((res) => setTimeout(res, 1500));
    pc.close();
    out.webrtc.candidates = candidates;
  } catch (e) {
    out.webrtc.error = String(e);
  }
  return out;
})()
"""

DANGER_MARKERS = (
    "issue found",
    "automated browser detected",
    "cannot pass turnstile",
    "webgl is disabled",
    "challenge_denied",
    "stuck? troubleshoot",
    "attention required",
    "access denied",
)


def evaluate_fingerprint(browser: ChromiumProcess) -> dict[str, Any]:
    assert browser.conn is not None
    res = browser.conn.call(
        "Runtime.evaluate",
        {
            "expression": FINGERPRINT_JS,
            "awaitPromise": True,
            "returnByValue": True,
        },
        timeout=15,
    )
    if res.get("exceptionDetails"):
        raise RuntimeError(
            "fingerprint JS failed: "
            + sanitize_text(
                str((res["exceptionDetails"].get("exception") or {}).get("description") or ""),
                300,
            )
        )
    return dict((res.get("result") or {}).get("value") or {})


def _text_of_page(browser: ChromiumProcess) -> str:
    """Видимый текст страницы (без script/style) для диагностического отчёта Gate 0."""
    if browser.conn is not None:
        try:
            res = browser.conn.call(
                "Runtime.evaluate",
                {
                    "expression": "document.body ? document.body.innerText : ''",
                    "returnByValue": True,
                },
                timeout=4,
            )
            val = (res.get("result") or {}).get("value")
            if isinstance(val, str):
                return " ".join(val.split())
        except (CDPError, CDPTimeout):
            pass
    html = browser.get_html().lower()
    out = []
    in_tag = False
    for ch in html:
        if ch == "<":
            in_tag = True
        elif ch == ">":
            in_tag = False
            out.append(" ")
        elif not in_tag:
            out.append(ch)
    return " ".join("".join(out).split())


def run_turnstile_page(
    config: Config,
    logger: Logger,
    url: str,
    timeout_s: float,
    fingerprint_only: bool,
) -> dict[str, Any]:
    os.makedirs(config.data_dir, mode=0o700, exist_ok=True)
    xvfb = XvfbManager(config, logger)
    egress = EgressChecker(
        proxy_url=config.proxy_url,
        username=config.proxy_username,
        password=config.proxy_password,
        require_warp=config.require_warp,
        trace_url=config.warp_trace_url,
        expected_ip=config.warp_expected_ip,
        expected_ip_prefix=config.warp_expected_ip_prefix,
        allow_direct=config.allow_direct,
    )
    q_proxy = egress.check()
    report: dict[str, Any] = {
        "egress": q_proxy.as_dict(),
        "chrome_bin": config.chrome_bin,
        "display": config.display,
        "xvfb": config.xvfb,
    }
    bridge = None
    browser = None
    profile_dir = os.path.join(config.data_dir, "gate0-profile")
    try:
        xvfb.ensure()
        bridge_port = None
        if not config.allow_direct and egress.proxy is not None:
            bridge = LocalProxyBridge(egress.proxy)
            bridge_port = bridge.start()
        browser = ChromiumProcess(config, logger, bridge_port=bridge_port)
        browser.launch(profile_dir, cookies=[])
        assert browser.conn is not None
        try:
            ver = browser.conn.call("Browser.getVersion", timeout=5)
            report["browserVersion"] = ver
        except (CDPError, CDPTimeout):
            pass
        report["fingerprint"] = evaluate_fingerprint(browser)
        if fingerprint_only:
            report["ok"] = True
            return report
        deadline = time.monotonic() + timeout_s
        browser.navigate_get(url, deadline)
        clicked = False
        start = time.monotonic()
        next_discovery = start + config.challenge_quiet_s
        next_text = start
        final_text = ""
        ok = False
        while time.monotonic() < deadline:
            browser.pump_events(0.25)
            info = browser.target_info()
            title = str(info.get("title") or "")
            now = time.monotonic()
            if now >= next_text:
                # фиксированный интервал, не постоянный JS-опрос
                final_text = _text_of_page(browser)
                next_text = now + 1.5
            lower_text = final_text.lower()
            bad = [m for m in DANGER_MARKERS if m in lower_text or m in title.lower()]
            if bad:
                report["errorMarkers"] = bad
                break
            if "turnstile status: success" in lower_text or (
                "security check passed" in lower_text
            ):
                ok = True
                report["turnstileSuccess"] = True
                break
            if not clicked and now >= next_discovery:
                widget = find_turnstile_widget(browser.conn, browser.tracker, browser.main_frame_id)
                next_discovery = now + config.challenge_discovery_interval_s
                if widget.present and widget.click and not widget.verifying and not widget.success:
                    fallback = widget.source.endswith("-region")
                    if fallback and (now - start) < config.challenge_fallback_click_s:
                        continue
                    human_click(
                        browser.conn,
                        widget.click[0],
                        widget.click[1],
                        screen_w=browser._screen_w,
                        screen_h=browser._screen_h,
                    )
                    clicked = True
                    report["clicked"] = {"x": round(widget.click[0], 1),
                                         "y": round(widget.click[1], 1),
                                         "source": widget.source}
        report["finalUrl"] = browser.get_url()
        report["title"] = str(browser.target_info().get("title") or "")
        report["pageTextSample"] = sanitize_text(final_text, 1500)
        # фиксируем предупреждения тестовой страницы (например, программный WebGL),
        # не выдавая их за успешное прохождение Turnstile
        lower = final_text.lower()
        if "generic or software graphics renderer" in lower or "webgl_spoofed" in lower:
            report["webglFlagged"] = "Generic or Software Graphics Renderer"
        report["ok"] = ok and not report.get("errorMarkers")
        return report
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
        if bridge is not None:
            bridge.stop()
        xvfb.stop()
        shutil.rmtree(profile_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="tailorr Gate 0 (WebGL/Turnstile check)")
    parser.add_argument(
        "--url",
        default="https://browser-compat.turnstile.workers.dev/",
        help="тестовая страница Cloudflare Turnstile",
    )
    parser.add_argument("--runs", type=int, default=1, help="число прогонов (для Gate 0: 3)")
    parser.add_argument("--timeout", type=float, default=90.0, help="таймаут одного прогона, с")
    parser.add_argument("--fingerprint-only", action="store_true")
    args = parser.parse_args(argv)

    config = Config.from_env()
    config.validate()
    logger = Logger(config.log_level)
    reports = []
    all_ok = True
    for i in range(max(1, args.runs)):
        try:
            rep = run_turnstile_page(
                config, logger, args.url, args.timeout, args.fingerprint_only
            )
        except Exception as exc:  # noqa: BLE001
            rep = {"ok": False, "error": sanitize_text(exc, 400)}
        rep["run"] = i + 1
        reports.append(rep)
        all_ok = all_ok and bool(rep.get("ok"))
        time.sleep(2.0)
    output = {"ok": all_ok, "runs": len(reports), "reports": reports}
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
