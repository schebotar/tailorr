import unittest
from unittest import mock

from tailorr.challenge import (
    AttachedTarget,
    TargetTracker,
    find_turnstile_widget,
    human_click,
    is_challenge_state,
)


class FakeCDP:
    def __init__(self, handlers):
        self.handlers = handlers
        self.calls = []
        self.events = []

    def call(self, method, params=None, timeout=10, session_id=None):
        self.calls.append((method, params or {}, session_id))
        key = (session_id, method)
        fn = self.handlers.get(key) or self.handlers.get(method)
        if fn is None:
            raise AssertionError(f"unexpected call {method} session={session_id}")
        return fn(params or {})

    def pop_event(self, predicate):
        return None


def node(node_id, name, attrs=None, children=None, backend=None, node_type=1):
    n = {
        "nodeId": node_id,
        "nodeName": name,
        "nodeType": node_type,
        "attributes": [],
        "children": children or [],
    }
    if attrs:
        for k, v in attrs.items():
            n["attributes"].extend([k, v])
    if backend:
        n["backendNodeId"] = backend
    return n


def quad(x, y, w, h):
    return [x, y, x + w, y, x + w, y + h, x, y + h]


class ChallengeStateTests(unittest.TestCase):
    def test_challenge_detection(self):
        self.assertTrue(
            is_challenge_state(
                {"status": 403, "headers": {"cf-mitigated": "challenge"}, "url": "https://rutracker.org/x"},
                {"title": "RuTracker", "url": "https://rutracker.org/x"},
                [],
            )
        )
        self.assertTrue(
            is_challenge_state(
                {"status": 200, "headers": {}, "url": "https://rutracker.org/x"},
                {"title": "Just a moment...", "url": "https://rutracker.org/x"},
                [],
            )
        )
        self.assertTrue(
            is_challenge_state(
                {"status": 200, "headers": {}, "url": "https://rutracker.org/cdn-cgi/challenge-platform/x"},
                {"title": "RuTracker", "url": "https://rutracker.org/x"},
                [],
            )
        )
        self.assertTrue(
            is_challenge_state(
                {"status": 200, "headers": {}, "url": "https://rutracker.org/x"},
                {"title": "RuTracker", "url": "https://rutracker.org/x"},
                [AttachedTarget("t", "s", "iframe", "https://challenges.cloudflare.com/cdn-cgi/x")],
            )
        )
        self.assertFalse(
            is_challenge_state(
                {"status": 200, "headers": {"server": "cloudflare"}, "url": "https://rutracker.org/forum/tracker.php"},
                {"title": "RuTracker.org", "url": "https://rutracker.org/forum/tracker.php"},
                [],
            )
        )
        self.assertFalse(
            is_challenge_state(
                {"status": 403, "headers": {"server": "cloudflare"}, "url": "https://rutracker.org/login.php"},
                {"title": "RuTracker.org", "url": "https://rutracker.org/login.php"},
                [],
            )
        )


class WidgetTests(unittest.TestCase):
    def test_oopif_widget_click_coordinates(self):
        main_tree = {
            "frameTree": {
                "frame": {"id": "main"},
                "childFrames": [{"frame": {"id": "f1", "parentId": "main", "url": "https://challenges.cloudflare.com/x"}}],
            }
        }
        child_root = node(
            1,
            "HTML",
            children=[
                node(
                    2,
                    "BODY",
                    children=[
                        node(3, "INPUT", {"type": "checkbox", "id": "cf-chl-widget-abc"}),
                    ],
                )
            ],
        )
        handlers = {
            "Page.getFrameTree": lambda p: main_tree if p.get("__session__") is None else main_tree,
            ("child", "Page.getFrameTree"): lambda p: {"frameTree": {"frame": {"id": "f1", "parentId": "main"}}},
            ("child", "DOM.getDocument"): lambda p: {"root": child_root},
            ("child", "DOM.getOuterHTML"): lambda p: {"outerHTML": "<html>Verify you are human</html>"},
            ("child", "DOM.getBoxModel"): lambda p: {"model": {"content": quad(10, 15, 20, 20)}},
            "DOM.getDocument": lambda p: {"root": node(99, "HTML", children=[node(100, "IFRAME", {"src": "https://challenges.cloudflare.com/x"})])},
            "DOM.getOuterHTML": lambda p: {"outerHTML": "<html><iframe src='https://challenges.cloudflare.com/x'></iframe></html>"},
            "DOM.getFrameOwner": lambda p: {"nodeId": 100},
            "DOM.getBoxModel": lambda p: {"model": {"content": quad(100, 200, 300, 65)}},
        }
        fake = FakeCDP(handlers)
        tracker = TargetTracker(fake)
        tracker.attached["f1"] = AttachedTarget(
            target_id="f1",
            session_id="child",
            target_type="iframe",
            url="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/x",
            frame_id="f1",
        )
        state = find_turnstile_widget(fake, tracker, "main")
        self.assertTrue(state.present)
        self.assertIsNotNone(state.click)
        # offset (100,200) + элемент (10+10, 15+10) = (120,225)
        self.assertAlmostEqual(state.click[0], 120.0)
        self.assertAlmostEqual(state.click[1], 225.0)
        self.assertEqual(state.source, "oopif-element")
        self.assertFalse(state.verifying)

    def test_verifying_detected_in_oopif(self):
        main_tree = {"frameTree": {"frame": {"id": "main"}}}
        text_node = {
            "nodeId": 3,
            "nodeName": "#text",
            "nodeType": 3,
            "nodeValue": "Verifying you are human. This may take a few seconds.",
        }
        child_root = node(1, "HTML", children=[node(2, "BODY", children=[text_node])])
        handlers = {
            "Page.getFrameTree": lambda p: main_tree,
            ("child", "Page.getFrameTree"): lambda p: {"frameTree": {"frame": {"id": "f1", "parentId": "main"}}},
            ("child", "DOM.getDocument"): lambda p: {"root": child_root},
            ("child", "DOM.getBoxModel"): lambda p: {"model": {"content": quad(0, 0, 300, 65)}},
            "DOM.getDocument": lambda p: {"root": node(99, "HTML")},
            ("child", "DOM.getOuterHTML"): lambda p: {"outerHTML": ""},
            "DOM.getFrameOwner": lambda p: {"nodeId": 100},
            "DOM.getBoxModel": lambda p: {"model": {"content": quad(50, 60, 300, 65)}},
        }
        fake = FakeCDP(handlers)
        tracker = TargetTracker(fake)
        tracker.attached["f1"] = AttachedTarget(
            "f1", "child", "iframe", "https://challenges.cloudflare.com/x", frame_id="f1"
        )
        state = find_turnstile_widget(fake, tracker, "main")
        self.assertTrue(state.present)
        self.assertTrue(state.verifying)

    def test_human_click_events(self):
        fake = FakeCDP({"Input.dispatchMouseEvent": lambda p: {}})
        with mock.patch("tailorr.challenge.time.sleep", return_value=None):
            human_click(fake, 500.0, 300.0, 1920, 1080)
        types = [c[1]["type"] for c in fake.calls]
        self.assertIn("mouseMoved", types)
        self.assertEqual(types[-2:], ["mousePressed", "mouseReleased"])
        moved = [c[1] for c in fake.calls if c[1]["type"] == "mouseMoved"]
        self.assertGreater(len(moved), 10)
        last = moved[-1]
        self.assertAlmostEqual(last["x"], 500.0)
        self.assertAlmostEqual(last["y"], 300.0)
        pressed = [c[1] for c in fake.calls if c[1]["type"] == "mousePressed"][0]
        self.assertEqual(pressed["button"], "left")


if __name__ == "__main__":
    unittest.main()
