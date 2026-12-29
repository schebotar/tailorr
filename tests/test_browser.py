import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from tailorr.browser import (
    BrowserError,
    BrowserManager,
    ChallengeFailed,
    RequestTimeout,
    normalize_cookie,
)
from tailorr.config import Config
from tailorr.logging_utils import Logger
from tailorr.metrics import Metrics
from tailorr.proxy import EgressInfo, EgressUnavailable


class FakeEgress:
    def __init__(self, error=None):
        self.error = error
        self.proxy = None
        self.checks = 0

    def check(self):
        self.checks += 1
        if self.error:
            raise self.error
        return EgressInfo(ip="104.28.1.2", warp="on", colo="AMS", loc="NL", proxy="fake")

    def snapshot(self):
        return {"ok": self.error is None, "info": None,
                "error": str(self.error) if self.error else None}


class FakeTracker:
    def iframe_targets(self):
        return []


class FakeBrowser:
    def __init__(self):
        self.alive = True
        self.closed = False
        self.conn = None
        self.tracker = FakeTracker()
        self.main_frame_id = "main"
        self.user_agent = "Mozilla/5.0 (X11; Linux x86_64) Chrome/156"
        self.main_response = {
            "url": "https://rutracker.org/forum/index.php",
            "status": 200,
            "headers": {"server": "cloudflare"},
        }
        self.loaded = True
        self._screen_w = 1920
        self._screen_h = 1080
        self.actions = []
        self.target_info_obj = {
            "title": "RuTracker.org",
            "url": "https://rutracker.org/forum/index.php",
        }
        self.navigate_response = dict(self.main_response)
        self.reload_response = dict(self.main_response)
        self.post_response = dict(self.main_response)
        self.navigate_error = None
        self.html = "<!DOCTYPE html><html><title>RuTracker.org</title></html>"
        self.cookies = [
            {"name": "cf_clearance", "value": "fresh", "domain": ".rutracker.org",
             "path": "/", "httpOnly": True, "secure": True, "expires": 0,
             "sameSite": "None"},
            {"name": "bb_session", "value": "login", "domain": "rutracker.org",
             "path": "/", "httpOnly": True, "secure": False, "expires": 0,
             "sameSite": "Lax"},
        ]
        self.screenshot = "iVBORw0KGgo="

    def set_extra_headers(self, headers):
        self.actions.append(("headers", headers))

    def set_cookies(self, cookies):
        self.actions.append(("cookies_in", cookies))

    def navigate_get(self, url, deadline):
        self.actions.append(("navigate", url))
        if self.navigate_error:
            raise self.navigate_error
        self.main_response = dict(self.navigate_response)
        self.loaded = True
        return self.main_response

    def submit_post(self, url, fields, deadline):
        self.actions.append(("post", url, fields))
        self.main_response = dict(self.post_response)
        self.loaded = True
        return self.main_response

    def reload(self, deadline):
        self.actions.append(("reload",))
        self.main_response = dict(self.reload_response)
        self.loaded = True
        return self.main_response

    def target_info(self):
        return dict(self.target_info_obj)

    def delete_cookies_named(self, name):
        self.actions.append(("delete_cookie", name))
        self.cookies = [c for c in self.cookies if c["name"] != name]

    def pump_events(self, timeout=0.0):
        return False

    def get_url(self):
        return self.target_info_obj.get("url", "")

    def get_html(self):
        return self.html

    def get_cookies(self):
        return list(self.cookies)

    def capture_screenshot(self):
        return self.screenshot

    def close(self):
        self.closed = True
        self.alive = False


def challenge_resp(ray="ray-1"):
    return {
        "url": "https://rutracker.org/forum/tracker.php",
        "status": 403,
        "headers": {"cf-mitigated": "challenge", "cf-ray": ray},
    }


class BrowserManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = Config(
            data_dir=self.tmp,
            min_request_interval_s=0,
            allow_direct=True,
            clearance_backoff_s=0,
            challenge_retry_backoff_s=0,
        )
        self.logger = Logger("info", stream=open(os.devnull, "w"))
        self.metrics = Metrics()
        self.manager = BrowserManager(self.cfg, self.logger, self.metrics)
        self.manager.egress = FakeEgress()
        self.created = []
        self.configure_browser = None

        def fake_ensure(session):
            if self.manager._browser is None or not self.manager._browser.alive:
                b = FakeBrowser()
                self.created.append(b)
                if self.configure_browser:
                    self.configure_browser(len(self.created), b)
                self.manager._browser = b
                self.manager._active_session = session.session_id
            return self.manager._browser

        self.manager._ensure_browser = fake_ensure

    def tearDown(self):
        self.manager.stop()

    def req(self, **overrides):
        base = {
            "method": "GET",
            "url": "https://rutracker.org/forum/tracker.php?nm=test",
            "headers": {},
            "cookies": [],
            "post_data": [],
            "return_only_cookies": False,
            "return_screenshot": False,
            "wait_seconds": 0.0,
            "session_id": None,
        }
        base.update(overrides)
        return base

    def test_success_saves_cookies_and_returns_solution(self):
        result = self.manager.perform_request(
            self.req(return_screenshot=True), time.monotonic() + 10
        )
        sol = result["solution"]
        self.assertIn("RuTracker.org", sol["response"])
        self.assertEqual(sol["status"], 200)
        self.assertEqual(sol["userAgent"], self.created[0].user_agent)
        self.assertEqual(sol["screenshot"], self.created[0].screenshot)
        names = [c["name"] for c in sol["cookies"]]
        self.assertIn("cf_clearance", names)
        session = self.manager.store.get(None)
        self.assertEqual(len(session.cookies), 2)
        self.assertEqual(session.user_agent, self.created[0].user_agent)

    def test_return_only_cookies(self):
        result = self.manager.perform_request(
            self.req(return_only_cookies=True), time.monotonic() + 10
        )
        sol = result["solution"]
        self.assertEqual(sol["response"], "")
        self.assertEqual(sol["headers"], {})
        self.assertTrue(sol["cookies"])
        self.assertNotIn("screenshot", sol)

    def test_post_request_uses_form_submit(self):
        result = self.manager.perform_request(
            self.req(
                method="POST",
                url="https://rutracker.org/forum/login.php",
                post_data=[("login_username", "u"), ("login_password", "p")],
            ),
            time.monotonic() + 10,
        )
        self.assertEqual(result["message"], "Challenge not detected!")
        self.assertTrue(any(a[0] == "post" for a in self.created[0].actions))

    def test_clearance_invalidation_reload_normal(self):
        session = self.manager.store.get(None, create_default=True)
        session.cookies = [
            {"name": "cf_clearance", "value": "old", "domain": ".rutracker.org",
             "path": "/", "secure": True, "httpOnly": True, "expires": 0,
             "sameSite": "None"},
            {"name": "bb_session", "value": "login", "domain": "rutracker.org",
             "path": "/", "secure": False, "httpOnly": True, "expires": 0,
             "sameSite": "Lax"},
        ]
        self.manager.store.save(session)

        def configure(i, b):
            b.navigate_response = challenge_resp()
            b.reload_response = {
                "url": "https://rutracker.org/forum/tracker.php",
                "status": 200,
                "headers": {"server": "cloudflare"},
            }
            b.target_info_obj = {
                "title": "RuTracker.org",
                "url": "https://rutracker.org/forum/tracker.php",
            }

        self.configure_browser = configure
        result = self.manager.perform_request(self.req(), time.monotonic() + 10)
        self.assertEqual(result["message"], "Challenge not detected!")
        b = self.created[0]
        self.assertIn(("delete_cookie", "cf_clearance"), b.actions)
        self.assertIn(("reload",), b.actions)
        names = [c["name"] for c in self.manager.store.get(None).cookies]
        self.assertIn("bb_session", names)

    def test_challenge_retry_then_success(self):
        def configure(i, b):
            b.navigate_response = challenge_resp("ray-1")
            b.main_response = dict(b.navigate_response)
            b.target_info_obj = {
                "title": "Just a moment...",
                "url": "https://rutracker.org/forum/tracker.php",
            }

        self.configure_browser = configure

        def fake_solve(browser, config, deadline, logger, metrics=None):
            if len(self.created) == 1:
                raise ChallengeFailed("challenge_wait", "Just a moment...", "ray-1")
            browser.main_response = {
                "url": "https://rutracker.org/forum/tracker.php",
                "status": 200,
                "headers": {},
            }
            browser.target_info_obj = {
                "title": "RuTracker.org",
                "url": "https://rutracker.org/forum/tracker.php",
            }
            browser.loaded = True
            return True

        with mock.patch("tailorr.browser.solve_challenge", side_effect=fake_solve):
            result = self.manager.perform_request(self.req(), time.monotonic() + 10)
        self.assertEqual(result["message"], "Challenge solved!")
        self.assertEqual(len(self.created), 2)
        self.assertEqual(self.metrics.get("challenge_failed"), 1)
        self.assertTrue(self.created[0].closed)

    def test_challenge_failure_closes_browser_and_returns_error(self):
        def configure(i, b):
            b.navigate_response = challenge_resp("ray-2")
            b.main_response = dict(b.navigate_response)
            b.target_info_obj = {
                "title": "Just a moment...",
                "url": "https://rutracker.org/forum/tracker.php",
            }

        self.configure_browser = configure
        with mock.patch(
            "tailorr.browser.solve_challenge",
            side_effect=ChallengeFailed("challenge_wait", "Just a moment...", "ray-2"),
        ):
            with self.assertRaises(BrowserError) as ctx:
                self.manager.perform_request(self.req(), time.monotonic() + 10)
        self.assertIn("Error solving the challenge", str(ctx.exception))
        self.assertNotIn("<html>", str(ctx.exception))
        self.assertEqual(len(self.created), 2)
        self.assertTrue(all(b.closed for b in self.created))
        self.assertEqual(self.metrics.get("challenge_failed"), 2)

    def test_navigation_timeout_cleans_up(self):
        def configure(i, b):
            b.navigate_error = RequestTimeout("Navigation timeout")

        self.configure_browser = configure
        with self.assertRaises(RequestTimeout):
            self.manager.perform_request(self.req(), time.monotonic() + 10)
        self.assertTrue(self.created[0].closed)
        self.assertIsNone(self.manager._browser)

    def test_egress_error_no_browser_launch(self):
        self.manager.egress = FakeEgress(EgressUnavailable("proxy down"))
        with self.assertRaises(BrowserError) as ctx:
            self.manager.perform_request(self.req(), time.monotonic() + 10)
        self.assertIn("Egress unavailable", str(ctx.exception))
        self.assertEqual(self.created, [])
        self.assertEqual(self.metrics.get("egress_failures"), 1)

    def test_rate_limit_between_requests(self):
        self.cfg.min_request_interval_s = 0.15
        t0 = time.monotonic()
        self.manager.perform_request(self.req(), time.monotonic() + 10)
        self.manager.perform_request(self.req(), time.monotonic() + 10)
        self.assertGreaterEqual(time.monotonic() - t0, 0.14)

    def test_session_commands(self):
        sid, fresh = self.manager.create_session("named")
        self.assertTrue(fresh)
        self.assertEqual(self.manager.list_sessions(), ["named"])
        self.assertTrue(self.manager.destroy_session("named"))
        self.assertEqual(self.manager.list_sessions(), [])
        self.assertFalse(self.manager.destroy_session("named"))

    def test_cookie_normalize(self):
        c = normalize_cookie(
            {"name": "a", "value": "b", "domain": ".rutracker.org", "path": "/",
             "secure": True, "httpOnly": True, "expires": -1}
        )
        self.assertEqual(c["expires"], 0)
        self.assertEqual(c["sameSite"], "None")


if __name__ == "__main__":
    unittest.main()
