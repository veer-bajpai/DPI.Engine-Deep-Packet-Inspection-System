import unittest

from fastapi import HTTPException
from fastapi.testclient import TestClient

from web.main import app, parse_engine_options
from web.system_analysis import SystemSampler, classify_host, service_for_port


class EngineOptionTests(unittest.TestCase):
    def test_builds_engine_arguments(self):
        options = parse_engine_options(["YouTube", "TikTok"], ["192.168.1.50"], ["*.tiktok.com"], 2, 4)
        self.assertEqual(options.workers, 8)
        self.assertEqual(
            options.args(),
            ["--block-app", "YouTube", "--block-app", "TikTok", "--block-ip", "192.168.1.50",
             "--block-domain", "*.tiktok.com", "--lbs", "2", "--fps", "4"],
        )

    def test_rejects_values_that_could_reach_argv(self):
        for kwargs in ({"block_app": ["Foo"]}, {"block_ip": ["1.2.3"]}, {"block_domain": ["a;rm -rf"]},
                       {"lbs": 9}, {"block_domain": ["--help"]}):
            with self.assertRaises(HTTPException):
                parse_engine_options(**kwargs)


class SystemAnalysisTests(unittest.TestCase):
    def test_host_classification_matches_engine_families(self):
        self.assertEqual(classify_host("lhr48s27-in-f14.1e100.net"), "Google")
        self.assertEqual(classify_host("lb-140-82-112-3-iad.github.com"), "GitHub")
        self.assertEqual(classify_host("www.netflix.com"), "Netflix")
        self.assertIsNone(classify_host("example.org"))
        self.assertEqual(service_for_port(443), "HTTPS")

    def test_snapshot_shape(self):
        sampler = SystemSampler(resolve_dns=False)
        try:
            snap = sampler.snapshot()
        finally:
            sampler.close()
        self.assertEqual(snap["type"], "sys_snapshot")
        self.assertGreater(snap["process_count"], 0)
        for key in ("apps", "nics", "connections", "listening_ports", "cpu_percent", "mem_percent"):
            self.assertIn(key, snap)

    def test_endpoint_refuses_remote_clients(self):
        client = TestClient(app, client=("203.0.113.9", 5555))
        response = client.post("/system-analysis-stream", json={"duration": 5})
        self.assertEqual(response.status_code, 403)

    def test_endpoint_streams_for_local_client(self):
        client = TestClient(app, client=("127.0.0.1", 5555))
        with client.stream("POST", "/system-analysis-stream", json={"duration": 5, "resolve_dns": False}) as response:
            self.assertEqual(response.status_code, 200)
            body = "".join(response.iter_text())
        self.assertIn('"sys_start"', body)
        self.assertIn('"sys_snapshot"', body)
        self.assertIn('"sys_complete"', body)


if __name__ == "__main__":
    unittest.main()
