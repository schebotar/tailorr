import http.client
import json
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET

from tailorr.config import Config
from tailorr.logging_utils import Logger
from tailorr.metrics import Metrics
from tailorr.models import Release, SearchQuery
from tailorr.server import ServerThread, TailorrHTTPServer
from tailorr.service import IndexerService


class FakeHTTP:
    pass


class FakeEgress:
    def snapshot(self):
        return {"ok": True, "info": {"ip": "104.28.1.2", "warp": "on"}, "error": None}


class FakeBrowser:
    alive = False


class FakeManager:
    def __init__(self):
        self.egress = FakeEgress()
        self._browser = FakeBrowser()


class FakeIndexer:
    def __init__(self, idx, name):
        self.id = idx
        self.name = name
        self.queries = []
        self.fail = None

    def search(self, query: SearchQuery):
        self.queries.append(query)
        if self.fail:
            raise self.fail
        if query.categories and not any(c in (2000, 2000) and self.id == "rutracker" for c in query.categories):
            if self.id == "rutor" and 2000 not in query.categories:
                return []
        if query.categories and 2000 not in query.categories and 5000 not in query.categories and self.id == "rutor":
            return []
        title = f"{self.name}: {query.q} [2000] WEB-DL 1080p"
        return [
            Release(
                indexer=self.id,
                indexer_name=self.name,
                tracker_id=self.id,
                title=title,
                guid=f"https://example.test/{self.id}/1",
                details=f"https://example.test/{self.id}/1",
                link=f"https://tailorr.example.com/api/v2.0/indexers/{self.id}/download?apikey=testkey&id=1",
                size=1024,
                seeders=10,
                peers=2,
                publish_date="2026-01-01T12:00:00+03:00",
                categories=[2000],
                tracker_category=7 if self.id == "rutracker" else 1,
                category_desc="Movies",
                magnet="magnet:?xt=urn:btih:" + "a" * 40 if self.id == "rutor" else "",
                infohash="a" * 40 if self.id == "rutor" else "",
            )
        ]

    def download(self, ident):
        return b"d8:announce4:teste", "test.torrent"


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = Config(
            data_dir=self.tmp,
            allow_direct=True,
            api_key="testkey",
            public_base_url="https://tailorr.example.com",
            cache_ttl_s=0,
        )
        self.logger = Logger("info", stream=open(os.devnull, "w"))
        self.service = IndexerService(
            self.cfg, self.logger, FakeManager(), FakeHTTP(), metrics=Metrics()
        )
        self.rt = FakeIndexer("rutracker", "RuTracker.org")
        self.ru = FakeIndexer("rutor", "RuTor")
        self.service.indexers = {"rutracker": self.rt, "rutor": self.ru}

    def test_json_results_lampa_style(self):
        status, payload = self.service.results_json(
            "all", {"Query": ["matrix"], "Category[]": ["2000"]}
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["Results"]), 2)
        self.assertEqual(len(payload["Indexers"]), 2)
        self.assertEqual(self.rt.queries[-1].categories, [2000])
        self.assertEqual(self.ru.queries[-1].categories, [2000])
        item = payload["Results"][0]
        for key in ("Title", "Tracker", "Category", "Size", "Seeders", "Peers",
                    "PublishDate", "Link", "Details", "Guid", "MagnetUri", "InfoHash"):
            self.assertIn(key, item)
        self.assertEqual(item["Category"][0], 2000)
        self.assertEqual(item["Category"][1], 7)
        self.assertEqual(item["Tracker"], "RuTracker.org")

    def test_partial_failure_still_returns_results(self):
        self.rt.fail = RuntimeError("challenge failed")
        status, payload = self.service.results_json("all", {"Query": ["matrix"]})
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["Results"]), 1)
        by_id = {x["ID"]: x for x in payload["Indexers"]}
        self.assertEqual(by_id["rutracker"]["Status"], 0)
        self.assertIn("challenge failed", by_id["rutracker"]["Error"])
        self.assertEqual(by_id["rutor"]["Status"], 2)

    def test_torznab_caps_and_search(self):
        status, ctype, caps = self.service.torznab("all", {"t": ["caps"]})
        self.assertEqual(status, 200)
        root = ET.fromstring(caps)
        self.assertEqual(root.tag, "caps")
        self.assertEqual(root.find("server").attrib["title"], "tailorr")
        self.assertTrue(any(c.attrib.get("id") == "2000" for c in root.findall(".//category")))

        status, ctype, body = self.service.torznab(
            "all", {"t": ["search"], "q": ["matrix"], "cat": ["5000,2000"]}
        )
        self.assertEqual(status, 200)
        root = ET.fromstring(body)
        items = root.findall("./channel/item")
        self.assertEqual(len(items), 2)
        self.assertIn("matrix", items[0].findtext("title"))
        attrs = {a.attrib["name"]: a.attrib["value"] for a in items[0].findall(
            "{http://torznab.com/schemas/2015/feed}attr")}
        self.assertIn("seeders", attrs)
        # rutor item has magneturl and infohash
        rutor_item = [i for i in items if "RuTor" in i.findtext("title")][0]
        attrs_r = {a.attrib["name"]: a.attrib["value"] for a in rutor_item.findall(
            "{http://torznab.com/schemas/2015/feed}attr")}
        self.assertTrue(attrs_r["magneturl"].startswith("magnet:?"))

    def test_torznab_indexers_for_qbittorrent_plugin(self):
        status, ctype, body = self.service.torznab("all", {"t": ["indexers"], "configured": ["true"]})
        self.assertEqual(status, 200)
        root = ET.fromstring(body)
        self.assertEqual(root.tag, "indexers")
        ids = [x.attrib.get("id") for x in root.findall("indexer")]
        self.assertEqual(ids, ["rutracker", "rutor"])
        # в item должен быть jackettindexer (его читают TorrServer и qBittorrent-плагин)
        status, ctype, rss = self.service.torznab("all", {"t": ["search"], "q": ["matrix"]})
        item = ET.fromstring(rss).find("./channel/item")
        self.assertIn(item.findtext("jackettindexer"), ("RuTracker.org", "RuTor"))

    def test_torznab_get_returns_torrent(self):
        status, ctype, body = self.service.torznab("rutracker", {"t": ["get"], "id": ["1"]})
        self.assertEqual(status, 200)
        self.assertEqual(ctype, "application/x-bittorrent")
        self.assertTrue(body.startswith(b"d8:"))

    def test_http_server_routes_and_auth(self):
        server = TailorrHTTPServer(("127.0.0.1", 0), self.service, self.cfg, self.logger)
        thread = ServerThread(server)
        thread.start()
        port = server.server_address[1]
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/health")
            r = conn.getresponse()
            data = json.loads(r.read())
            self.assertEqual(r.status, 200)
            self.assertEqual(data["msg"], "tailorr is ready!")
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v2.0/indexers/all/results?Query=matrix&Category[]=2000")
            r = conn.getresponse()
            self.assertEqual(r.status, 401)
            r.read()
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "GET",
                "/api/v2.0/indexers/all/results?apikey=testkey&Query=matrix&Category[]=2000",
            )
            r = conn.getresponse()
            payload = json.loads(r.read())
            self.assertEqual(r.status, 200)
            self.assertEqual(len(payload["Results"]), 2)
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "GET",
                "/api/v2.0/indexers/rutor/download?apikey=testkey&id=123",
            )
            r = conn.getresponse()
            body = r.read()
            self.assertEqual(r.status, 200)
            self.assertTrue(body.startswith(b"d8:"))
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v2.0/indexers/all/results/torznab/api?t=caps")
            r = conn.getresponse()
            self.assertEqual(r.status, 401)
            r.read()
            conn.close()
        finally:
            thread.stop()


if __name__ == "__main__":
    unittest.main()
