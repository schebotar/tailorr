import os
import tempfile
import unittest

from tailorr.categories import rutor_ids_for
from tailorr.config import Config
from tailorr.http_client import ProxyHTTPClient
from tailorr.indexers.rutor import RutorIndexer
from tailorr.logging_utils import Logger

HTML = """
<table>
<tr class="tum"><td>06&nbsp;Сен&nbsp;26</td><td colspan="2">
<a class="downgif" href="//d.rutor.info/download/1105259"><img src="x"></a>
<a href="magnet:?xt=urn:btih:06555d165746e815b0ab5b16de37ed24f9142595&dn=Bad"><img src="m"></a>
<a href="/torrent/1105259/bad-matrix-dangerous-game-2026-mp3">Bad Matrix - Dangerous Game (2026) MP3 </a>
</td><td align="right">82.73&nbsp;MB</td><td align="center">
<span class="green"><img alt="S">&nbsp;12</span>&nbsp;<img alt="L"><span class="red">&nbsp;3</span>
</td></tr>
<tr class="gai"><td>09&nbsp;Июл&nbsp;26</td><td>
<a class="downgif" href="//d.rutor.info/download/1098254"></a>
<a href="magnet:?xt=urn:btih:f99edb3d16451a80283463eda2a9e8ea1fccacc9&dn=Matrix"></a>
<a href="/torrent/1098254/matrica-kvadrologija">Матрица. Квадрология / The Matrix (1999-2021) UHD BDRemux 2160p</a>
</td><td align="right">5</td><td align="right">265.94&nbsp;GB</td><td align="center">
<span class="green">16</span><span class="red">8</span>
</td></tr>
</table>
"""


class RutorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = Config(
            data_dir=self.tmp,
            allow_direct=True,
            api_key="testkey",
            public_base_url="https://tailorr.example.com",
            rutor_min_interval_s=0,
        )
        self.idx = RutorIndexer(
            self.cfg,
            Logger("info", stream=open(os.devnull, "w")),
            ProxyHTTPClient(allow_direct=True, proxy_url=""),
        )

    def test_category_filter_fixes_lampa_movies(self):
        # Lampa просит Category[]=2000 (фильмы): rutor должен опрашивать
        # разделы фильмов/мультипликации, а не фильтровать всё как Other.
        ids = rutor_ids_for([2000])
        self.assertIn(1, ids)
        self.assertIn(5, ids)
        self.assertIn(12, ids)
        self.assertNotIn(2, ids)  # музыка
        ids_tv = rutor_ids_for([5000])
        self.assertIn(4, ids_tv)
        self.assertIn(16, ids_tv)
        self.assertIn(6, ids_tv)
        self.assertIn(2, rutor_ids_for([3000]))
        self.assertIn(8, rutor_ids_for([4050]))

    def test_parse_search_rows(self):
        rows = self.idx.parse_search(HTML, 1)
        self.assertEqual(len(rows), 2)
        r = rows[0]
        self.assertEqual(r.title, "Bad Matrix - Dangerous Game (2026) MP3")
        self.assertEqual(r.size, int(82.73 * 1024 * 1024))
        self.assertEqual((r.seeders, r.peers), (12, 15))
        self.assertEqual(r.categories, [2000])
        self.assertEqual(r.tracker_category, 1)
        self.assertEqual(r.infohash, "06555d165746e815b0ab5b16de37ed24f9142595")
        self.assertIn("magnet:?xt=urn:btih:06555d16", r.magnet)
        self.assertIn("/api/v2.0/indexers/rutor/download?apikey=testkey&id=1105259", r.link)
        self.assertEqual(r.publish_date, "2026-09-06T00:00:00+03:00")
        r2 = rows[1]
        self.assertEqual(r2.size, int(265.94 * 1024 ** 3))
        self.assertEqual((r2.seeders, r2.peers), (16, 24))

    def test_parse_all_infers_category(self):
        rows = self.idx.parse_search(HTML, 0)
        self.assertEqual(rows[0].categories, [3000])
        self.assertEqual(rows[1].categories, [2000])
        self.assertEqual(rows[0].category_desc, "Audio")


if __name__ == "__main__":
    unittest.main()
