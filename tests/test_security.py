import unittest

from tailorr.security import (
    ValidationError,
    build_post_form_expression,
    parse_post_data,
    sanitize_url_for_log,
    validate_cookies,
    validate_headers,
    validate_session_id,
    validate_target_url,
)


class SecurityTests(unittest.TestCase):
    def test_url_allowlist(self):
        hosts = ["rutracker.org", "rutracker.net"]
        for url in (
            "https://rutracker.org/forum/tracker.php?nm=test",
            "http://rutracker.org/forum/index.php",
            "https://static.rutracker.net/a.js",
            "https://rutracker.org:443/forum/",
        ):
            out = validate_target_url(url, hosts)
            self.assertTrue(out.startswith("http"))
        for url in (
            "https://example.com/",
            "https://rutracker.org.evil.com/",
            "https://evilrutracker.org/",
            "ftp://rutracker.org/",
            "javascript:alert(1)",
            "https://user:pass@rutracker.org/",
            "https://rutracker.org:8443/",
            " https://rutracker.org/\nX: 1",
            "",
            None,
            123,
        ):
            with self.assertRaises(ValidationError, msg=str(url)):
                validate_target_url(url, hosts)

    def test_session_id(self):
        self.assertEqual(validate_session_id("abc_DEF-1.2"), "abc_DEF-1.2")
        self.assertIsNone(validate_session_id("", allow_empty=True))
        for bad in ("../x", "a/b", "a b", "x" * 65):
            with self.assertRaises(ValidationError):
                validate_session_id(bad)

    def test_headers(self):
        self.assertEqual(validate_headers({"X-Test": "1"}), {"X-Test": "1"})
        for bad in (
            {"Host": "x"},
            {"Cookie": "a=b"},
            {"Content-Length": "1"},
            {"X-Test": 1},
            ["X-Test"],
            {"Bad:Name": "1"},
        ):
            with self.assertRaises(ValidationError, msg=str(bad)):
                validate_headers(bad)

    def test_cookies(self):
        out = validate_cookies(
            [
                {
                    "name": "a",
                    "value": "b",
                    "path": "/",
                    "domain": "bot",
                    "secure": True,
                    "httpOnly": True,
                    "expires": 100,
                    "sameSite": "none",
                }
            ]
        )
        self.assertEqual(out[0]["name"], "a")
        self.assertEqual(out[0]["sameSite"], "None")
        self.assertEqual(out[0]["expires"], 100.0)
        out2 = validate_cookies("a=b; c=d", default_domain="rutracker.org")
        self.assertEqual([c["name"] for c in out2], ["a", "c"])
        self.assertEqual(out2[0]["domain"], "rutracker.org")
        with self.assertRaises(ValidationError):
            validate_cookies([{"value": "no-name"}])
        with self.assertRaises(ValidationError):
            validate_cookies([{"name": "a", "value": "b", "sameSite": "weird"}])

    def test_post_data(self):
        self.assertEqual(
            parse_post_data("?a=1&b=&login=%D0%92%D1%85%D0%BE%D0%B4&submit=1&a=2"),
            [("a", "1"), ("b", ""), ("login", "Вход"), ("a", "2")],
        )
        self.assertEqual(parse_post_data({"x": "y", "n": None}), [("x", "y"), ("n", "")])
        with self.assertRaises(ValidationError):
            parse_post_data(None)
        with self.assertRaises(ValidationError):
            parse_post_data(123)

    def test_form_expression(self):
        expr = build_post_form_expression(
            "https://rutracker.org/forum/login.php",
            [("login_username", "u"), ("login_password", 'p"</script>')],
        )
        self.assertIn("login.php", expr)
        self.assertIn("login_password", expr)
        self.assertIn("form.submit()", expr)
        # JS-строка должна быть корректно экранирована
        self.assertNotIn('p"</script>"', expr)

    def test_sanitize_url_log(self):
        x = sanitize_url_for_log("https://rutracker.org/forum/login.php?login_password=secret")
        self.assertNotIn("secret", x)
        self.assertIn("rutracker.org", x)


if __name__ == "__main__":
    unittest.main()
