import base64
import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode

from openray.config import Settings
from openray.domain import parse_uri
from openray.exports import build_snapshot, v2rayn_subscription, validate_clients_async, verify_snapshot
from openray.render import convert
from openray.storage import Store
from tests.test_domain import UUID, VLESS

CORES = Settings.from_env(Path(__file__).resolve().parents[1])


class V2rayNSubscriptionTests(unittest.TestCase):
    def test_supported_schemes_preserve_payloads_and_normalize_aliases(self):
        vmess = base64.b64encode(
            json.dumps({"add": "example.test", "port": 443, "id": UUID}).encode()
        ).decode()
        key = base64.b64encode(bytes(range(32))).decode()
        uris = [
            "vmess://" + vmess,
            VLESS.replace("vless://", "VLESS://") + "?security=tls&type=ws&path=%2Fhttp%3A%2F%2F#name",
            "trojan://secret@example.test:443?sni=example.test#name",
            "ss://YWVzLTEyOC1nY206cGFzcw@example.test:443#name",
            "socks://user:secret@example.test:1080#name",
            "socks5://example.test:1081#name",
            "hysteria2://secret@example.test:443?obfs=salamander&obfs-password=secret",
            "hy2://secret@example.test:444?sni=example.test#name",
            f"tuic://{UUID}:secret@example.test:443?congestion_control=bbr",
            "wireguard://" + key + "@example.test:51820?publickey=" + key,
            "wg://" + key + "@example.test:51821?publickey=" + key,
        ]
        proxies = [parse_uri(uri) for uri in uris]
        content, omissions = v2rayn_subscription(iter(proxies))
        self.assertEqual(omissions, [])
        self.assertTrue(content.endswith("\n"))
        for proxy, uri in zip(proxies, content.splitlines(), strict=True):
            with self.subTest(scheme=proxy.uri.split("://", 1)[0]):
                self.assertEqual(uri.split("://", 1), [proxy.scheme, proxy.uri.split("://", 1)[1]])
                self.assertEqual(parse_uri(uri).identity, proxy.identity)
        self.assertEqual(v2rayn_subscription([]), ("", []))

    def test_unhandled_protocols_are_omitted_and_reported(self):
        ssr = base64.urlsafe_b64encode(b"example.test:443:origin:aes-128-cfb:plain:cGFzcw").decode()
        proxies = [
            parse_uri(uri)
            for uri in (
                "http://user:secret@example.test:80#name",
                "https://user:secret@example.test:443#name",
                "ssr://" + ssr,
                "hysteria://example.test:443?auth=secret",
                f"juicity://{UUID}:secret@example.test:443",
            )
        ]
        content, omissions = v2rayn_subscription(proxies)
        self.assertEqual(content, "")
        self.assertEqual([item["id"] for item in omissions], [proxy.identity for proxy in proxies])
        self.assertEqual([item["scheme"] for item in omissions], [proxy.scheme for proxy in proxies])
        self.assertTrue(all(item["format"] == "v2rayn" and item["reason"] for item in omissions))

    def test_snapshot_includes_filtered_feed_and_preserves_complete_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with Store(root / "state.sqlite3") as store:
                for uri in (VLESS, "http://example.test:8080", "https://example.test:8443"):
                    store.add(parse_uri(uri), accepted=True)
                snapshot = build_snapshot(store, root, root / "snapshots")
            manifest = verify_snapshot(snapshot)
            self.assertIn("output/v2rayn.txt", manifest["files"])
            raw = (snapshot / "output/all_valid_proxies.txt").read_text(encoding="utf-8").splitlines()
            expected = [uri for uri in raw if uri.startswith("vless://")]
            feed = (snapshot / "output/v2rayn.txt").read_bytes()
            self.assertEqual(feed, (expected[0] + "\n").encode())
            self.assertEqual(manifest["proxy_count"], 3)
            self.assertEqual(len(raw), 3)
            report = json.loads((snapshot / "output/conversion_report.json").read_text(encoding="utf-8"))
            self.assertEqual({item["scheme"] for item in report["output/v2rayn.txt"]}, {"http", "https"})


@unittest.skipUnless(CORES.singbox and CORES.mihomo, "pinned client validators required")
class ClientExportTests(unittest.IsolatedAsyncioTestCase):
    async def test_ssr_wireguard_reality_https_client_schemas(self):
        ssr = (
            base64.urlsafe_b64encode(
                b"example.test:443:auth_sha1_v4:aes-128-cfb:plain:cGFzcw/?protoparam=MQ&obfsparam=bG9jYWxob3N0"
            )
            .decode()
            .rstrip("=")
        )
        key = base64.b64encode(bytes(range(32))).decode()
        proxies = [
            parse_uri("ssr://" + ssr),
            parse_uri(
                "wireguard://example.test:51820?"
                + urlencode(
                    {
                        "privatekey": key,
                        "publickey": key,
                        "address": "10.0.0.2/32,fd00::2/128",
                        "reserved": "0,1,2",
                    }
                )
            ),
            parse_uri(
                f"vless://{UUID}@example.test:443?"
                + urlencode(
                    {"security": "reality", "pbk": key.rstrip("="), "sid": "08", "sni": "example.test"}
                )
            ),
            parse_uri("https://user:password@example.test:443?insecure=1"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            templates = root / "src/converter"
            templates.mkdir(parents=True)
            clash, sing, _ = convert([])
            # This controlled schema test needs no external geodata/rule downloads.
            (templates / "config.yaml").write_text(json.dumps(clash), encoding="utf-8")
            (templates / "singbox.json").write_text(json.dumps(sing), encoding="utf-8")
            with Store(root / "state.sqlite3") as store:
                for proxy in proxies:
                    store.add(proxy, accepted=True)
                snapshot = build_snapshot(store, root, root / "snapshots")
            results = await validate_clients_async(snapshot, CORES.singbox, CORES.mihomo)
            self.assertEqual(len(results), 14)
            self.assertTrue(all(r["valid"] for r in results), results)

    async def test_hysteria2_gecko_and_hysteria_speeds_pass_client_gates(self):
        gecko = parse_uri("hysteria2://secret@example.test:443?obfs=gecko&obfs-password=pw&sni=example.test")
        proxies = [
            gecko,
            parse_uri(
                "hysteria2://secret@example.test:444?obfs=salamander&obfs-password=pw&sni=example.test"
            ),
            parse_uri("hysteria://example.test:443?auth=secret&upmbps=%2B50&downmbps=100"),
            parse_uri("hysteria://example.test:444?auth=secret&upmbps=-5&downmbps=100"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            templates = root / "src/converter"
            templates.mkdir(parents=True)
            clash, sing, _ = convert([])
            (templates / "config.yaml").write_text(json.dumps(clash), encoding="utf-8")
            (templates / "singbox.json").write_text(json.dumps(sing), encoding="utf-8")
            with Store(root / "state.sqlite3") as store:
                for proxy in proxies:
                    store.add(proxy, accepted=True)
                snapshot = build_snapshot(store, root, root / "snapshots")
            results = await validate_clients_async(snapshot, CORES.singbox, CORES.mihomo)
            self.assertEqual(len(results), 14)
            self.assertTrue(all(r["valid"] for r in results), results)

            all_uris = (snapshot / "output/all_valid_proxies.txt").read_text(encoding="utf-8")
            v2rayn_uris = (snapshot / "output/v2rayn.txt").read_text(encoding="utf-8")
            self.assertIn("obfs=gecko", all_uris)
            self.assertIn("obfs=gecko", v2rayn_uris)

            sing_cfg = json.loads(
                (snapshot / "output/converted/all_valid_proxies_singbox_config.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertTrue(
                any(
                    ob.get("type") == "hysteria2" and ob.get("obfs", {}).get("type") == "gecko"
                    for ob in sing_cfg["outbounds"]
                )
            )

            report = json.loads((snapshot / "output/conversion_report.json").read_text(encoding="utf-8"))
            self.assertIn(
                {
                    "id": gecko.identity,
                    "scheme": "hysteria2",
                    "format": "clash",
                    "reason": "mihomo supports only salamander Hysteria2 obfs",
                },
                report["output/converted/all_valid_proxies"],
            )
