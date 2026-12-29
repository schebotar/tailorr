import json
import os
import stat
import tempfile
import time
import unittest

from tailorr.config import Config
from tailorr.logging_utils import Logger
from tailorr.sessions import DEFAULT_SESSION_ID, SessionError, SessionStore


def make_config(tmp):
    c = Config(data_dir=tmp, proxy_url="socks5://127.0.0.1:1", allow_direct=True)
    return c


class SessionStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = make_config(self.tmp.name)
        self.logger = Logger("info", stream=open(os.devnull, "w"))
        self.store = SessionStore(self.cfg, self.logger)

    def test_create_list_destroy(self):
        state, fresh = self.store.create()
        self.assertTrue(fresh)
        self.assertIn(state.session_id, self.store.list_ids())
        state2, fresh2 = self.store.create(state.session_id)
        self.assertFalse(fresh2)
        self.assertEqual(state.session_id, state2.session_id)
        self.assertTrue(self.store.destroy(state.session_id))
        self.assertFalse(self.store.destroy(state.session_id))
        self.assertEqual(self.store.list_ids(), [])

    def test_default_session_hidden(self):
        state = self.store.get(None, create_default=True)
        self.assertEqual(state.session_id, DEFAULT_SESSION_ID)
        self.assertEqual(self.store.list_ids(), [])
        persisted = self.store.get(None)
        self.assertEqual(persisted.profile_dir, state.profile_dir)

    def test_named_session_missing(self):
        with self.assertRaises(SessionError):
            self.store.get("nope")

    def test_meta_persistence_and_permissions(self):
        state, _ = self.store.create("alice")
        state.cookies = [
            {"name": "cf_clearance", "value": "x", "domain": ".rutracker.org", "path": "/"},
            {"name": "bb_session", "value": "y", "domain": "rutracker.org", "path": "/"},
        ]
        state.user_agent = "UA"
        self.store.save(state)
        mode = stat.S_IMODE(os.stat(state.meta_path).st_mode)
        self.assertEqual(mode, 0o600)
        self.store2 = SessionStore(self.cfg, self.logger)
        loaded = self.store2.get("alice")
        self.assertEqual(loaded.user_agent, "UA")
        self.assertEqual(len(loaded.cookies), 2)

    def test_invalidate_clearance(self):
        state, _ = self.store.create("bob")
        state.cookies = [
            {"name": "cf_clearance", "value": "x"},
            {"name": "bb_session", "value": "y"},
        ]
        self.store.save(state)
        self.store.invalidate_clearance(state)
        names = [c["name"] for c in self.store.get("bob").cookies]
        self.assertEqual(names, ["bb_session"])

    def test_wipe_profile_keeps_meta(self):
        state, _ = self.store.create("carol")
        state.cookies = [{"name": "bb_session", "value": "y"}]
        self.store.save(state)
        junk = os.path.join(state.profile_dir, "Default", "Cookies")
        os.makedirs(os.path.dirname(junk), exist_ok=True)
        with open(junk, "w") as fh:
            fh.write("x")
        self.store.wipe_profile_dir(state)
        self.assertFalse(os.path.exists(junk))
        self.assertTrue(os.path.isfile(state.meta_path))
        loaded = self.store.get("carol")
        self.assertEqual(loaded.cookies[0]["name"], "bb_session")

    def test_expired_and_destroy_all(self):
        a, _ = self.store.create("a")
        b, _ = self.store.create("b")
        old = time.time() - 10000
        a.last_used = old
        self.store.save(a)
        self.cfg.session_idle_s = 100
        expired = self.store.expired(now=time.time())
        self.assertEqual(expired, ["a"])
        removed = self.store.destroy_all_named()
        self.assertEqual(sorted(removed), ["a", "b"])
        self.assertEqual(self.store.list_ids(), [])

    def test_meta_contains_no_plaintext_password_fields(self):
        state, _ = self.store.create("d")
        self.store.save(state)
        with open(state.meta_path) as fh:
            data = json.load(fh)
        self.assertNotIn("password", data)


if __name__ == "__main__":
    unittest.main()
