import os
import tempfile
import unittest

from tailorr.categories import rutracker_ids_for
from tailorr.config import Config
from tailorr.http_client import ProxyHTTPClient, HTTPResponse
from tailorr.indexers.rutracker import RuTrackerIndexer
from tailorr.logging_utils import Logger
from tailorr.models import SearchQuery

HTML = """
<table id="tor-tbl"><tbody>
<tr><th>f</th><th>t</th></tr>
<tr>
<td class="f-name-col"><div class="f-name"><a href="tracker.php?f=7">Зарубежное кино</a></div></td>
<td class="t-title-col"><div class="t-title"><a class="tLink" href="viewtopic.php?t=6341907">The Matrix [1999, WEB-DL 1080p]</a></div></td>
<td>c</td><td>d</td><td>e</td><td>f</td>
<td class="seeders"><b>19</b></td>
<td>5</td>
<td>209</td>
<td data-ts_text="1679802536">2023</td>
<td class="u-name-col">TRECA</td>
<td class="tor-size" data-ts_text="189518358"><a class="tr-dl" href="dl.php?t=6341907">Скачать</a></td>
</tr>
<tr>
<td class="f-name-col"><div class="f-name"><a href="tracker.php?f=9">Русские сериалы</a></div></td>
<td class="t-title-col"><div class="t-title"><a class="tLink" href="viewtopic.php?t=777">Сериал</a></div></td>
<td>c</td><td>d</td><td>e</td><td>f</td>
<td><b>7дн</b></td>
<td>2</td>
<td>3</td>
<td data-ts_text="1700000000">2023</td>
<td class="u-name-col">U</td>
<td class="tor-size" data-ts_text="1048576"><a class="tr-dl" href="dl.php?t=777">Скачать</a></td>
</tr>
</tbody></table>
"""


class FakeState:
    def __init__(self):
        self.cookies = [
            {"name": "bb_session", "value": "secret", "domain": ".rutracker.org", "path": "/"},
            {"name": "cf_clearance", "value": "cf", "domain": ".rutracker.org", "path": "/"},
        ]
        self.user_agent = "Mozilla/5.0 test"


class FakeStore:
    def __init__(self):
        self.state = FakeState()

    def get(self, sid=None, create_default=False):
        return self.state


class FakeManager:
    def __init__(self):
        self.store = FakeStore()
        self.calls = []

    def perform_request(self, request, deadline):
        self.calls.append(request)
        if request["method"] == "GET":
            html = '<html><form><input name="login_username"><input name="login_password"></form></html>'
        else:
            html = '<html><a id="logged-in-username">me</a></html>'
        return {
            "solution": {
                "response": html,
                "cookies": self.store.state.cookies,
                "userAgent": self.store.state.user_agent,
            }
        }


class FakeHttp:
    def __init__(self):
        self.calls = []

    def request(self, method, url, headers=None, allowed_hosts=None, timeout=None, **kw):
        self.calls.append((method, url, headers))
        return HTTPResponse(
            url=url,
            status=200,
            headers={"content-type": "application/x-bittorrent"},
            body=b"d8:announce4:teste",
        )


class RuTrackerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = Config(
            data_dir=self.tmp,
            allow_direct=True,
            api_key="testkey",
            public_base_url="https://tailorr.example.com",
            rutracker_username="user",
            rutracker_password="pass",
            rutracker_base_url="https://rutracker.org",
            rutracker_min_interval_s=0,
        )
        self.manager = FakeManager()
        self.http = FakeHttp()
        self.idx = RuTrackerIndexer(
            self.cfg,
            Logger("info", stream=open(os.devnull, "w")),
            self.manager,
            self.http,
        )

    def test_categories_maps_movies_and_tv(self):
        movies = rutracker_ids_for([2000])
        self.assertIn(7, movies)
        self.assertIn(22, movies)
        self.assertIn(2198, movies)  # HD Video
        self.assertNotIn(33, movies)  # аниме TV
        tv = rutracker_ids_for([5000])
        self.assertIn(9, tv)
        self.assertIn(33, tv)
        self.assertNotIn(7, tv)

    def test_parse_search(self):
        rows = self.idx.parse_search(HTML)
        self.assertEqual(len(rows), 2)
        r = rows[0]
        self.assertEqual(r.title, "The Matrix [1999, WEB-DL 1080p]")
        self.assertEqual(r.size, 189518358)
        self.assertEqual(r.seeders, 19)
        self.assertEqual(r.peers, 24)
        self.assertEqual(r.grabs, 209)
        self.assertEqual(r.categories, [2010])
        self.assertEqual(r.tracker_category, 7)
        self.assertEqual(r.details, "https://rutracker.org/forum/viewtopic.php?t=6341907")
        self.assertIn("id=dl.php%3Ft%3D6341907", r.link)
        self.assertEqual(r.publish_date, "2023-03-26T06:48:56+03:00")
        self.assertEqual(rows[1].seeders, 0)  # "7дн" — торрент не раздаётся

    def test_build_urls_uses_f_for_categories(self):
        urls = self.idx._build_urls(SearchQuery(q="matrix", categories=[2000]))
        self.assertEqual(len(urls), 1)
        self.assertIn("tracker.php?", urls[0])
        self.assertIn("f=", urls[0])
        self.assertIn("nm=matrix", urls[0])
        # без категорий f не добавляется
        urls2 = self.idx._build_urls(SearchQuery(q="matrix"))
        self.assertNotIn("f=", urls2[0])

    def test_normalize_query(self):
        self.assertEqual(self.idx._normalize_query("The Matrix 1999"), "The%Matrix%1999")
        self.assertEqual(self.idx._normalize_query("Матрица"), "Матрица")
        self.assertEqual(self.idx._normalize_query(""), "")

    def test_resolve_download_href_and_download(self):
        self.idx.parse_search(HTML)
        self.assertEqual(self.idx._resolve_download_href("6341907"), "dl.php?t=6341907")
        self.assertEqual(
            self.idx._resolve_download_href("https://rutracker.org/forum/viewtopic.php?t=777"),
            "dl.php?t=777",
        )
        self.assertEqual(
            self.idx._resolve_download_href(
                "https://tailorr.example.com/api/v2.0/indexers/rutracker/download?apikey=k&id=dl.php%3Ft%3D777"
            ),
            "dl.php?t=777",
        )
        data, name = self.idx.download("dl.php?t=6341907")
        self.assertTrue(data.startswith(b"d8:"))
        self.assertTrue(name.endswith(".torrent"))
        self.assertEqual(self.http.calls[-1][1], "https://rutracker.org/forum/dl.php?t=6341907")

    def test_login_posts_credentials_without_echo(self):
        self.idx._login()
        self.assertEqual(len(self.manager.calls), 2)
        self.assertEqual(self.manager.calls[0]["method"], "GET")
        call = self.manager.calls[1]
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["url"], "https://rutracker.org/forum/login.php")
        fields = dict(call["post_data"])
        self.assertEqual(fields["login_username"], "user")
        self.assertEqual(fields["login_password"], "pass")


if __name__ == "__main__":
    unittest.main()
