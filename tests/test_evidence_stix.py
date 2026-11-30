# -*- coding: utf-8 -*-
"""STIX 证据链导出 + IPv6 被动收集 + 指纹库外置加载 的单元测试。"""
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cybercensus as cc


class _FakeAsset(SimpleNamespace):
    pass


def _mk_asset(**kw):
    base = dict(host="oa.example.com", ip="1.2.3.4", ipv6={"2001:db8::1"},
                port="443", scheme="https", status="200", title="OA",
                asn="AS4134", asn_org="CT", beian="川ICP备12345号-1",
                cert_org="", credit_code="", confidence="确认",
                scope="", cloud="", reject_reason="",
                source={"probe"}, evidence=[
                    "A|页面备案号一致:川ICP备12345号",
                    "B|页脚单位一致:XX集团",
                    "C|域名含单位名拼音:xxjituan",
                    "bad-format-line"],
                analytics="", auth=None)
    base.update(kw)
    return _FakeAsset(**base)


class TestParseEvidence(unittest.TestCase):
    def test_parse_a_level(self):
        e = cc.parse_evidence("A|页面备案号一致:川ICP备12345号")
        self.assertEqual(e["weight"], "A")
        self.assertEqual(e["type"], "beian-match")
        self.assertIn("12345", e["value"])

    def test_parse_b_level(self):
        e = cc.parse_evidence("B|联系邮箱一致:it@example.com")
        self.assertEqual(e["weight"], "B")
        self.assertEqual(e["type"], "email-match")

    def test_parse_manual(self):
        e = cc.parse_evidence("人工复核|确认→存疑")
        self.assertEqual(e["type"], "human-review")

    def test_parse_bad_line_returns_none(self):
        self.assertIsNone(cc.parse_evidence("完全不是证据格式的行"))
        self.assertIsNone(cc.parse_evidence(""))
        self.assertIsNone(cc.parse_evidence(None))

    def test_unknown_type_gets_generic_code(self):
        e = cc.parse_evidence("C|某新型证据:值")
        self.assertTrue(e["type"].startswith("generic-"))


class TestStixExport(unittest.TestCase):
    def test_stix_object_structure(self):
        a = _mk_asset()
        obj = cc.stix_like_asset(a, org_names=("XX集团",))
        self.assertEqual(obj["type"], "observed-data")
        self.assertEqual(obj["spec_version"], "2.1")
        self.assertEqual(obj["cybercensus:confidence"], "confirmed")
        self.assertEqual(obj["relationship"]["relationship_type"], "belongs-to")
        self.assertEqual(obj["relationship"]["strength"], "strong")
        self.assertIn("domain-name:value = 'oa.example.com'", obj["pattern"])
        self.assertIn("ipv4-addr:value = '1.2.3.4'", obj["pattern"])
        # observations 带 v6
        self.assertEqual(obj["observations"]["ipv6"], ["2001:db8::1"])
        # 证据结构化：3 条有效 + 1 条坏行被跳过
        self.assertEqual(len(obj["evidence"]), 3)
        types = {e["type"] for e in obj["evidence"]}
        self.assertIn("beian-match", types)
        self.assertIn("generic-域名含单位名拼音", types)

    def test_suspected_strength(self):
        a = _mk_asset(confidence="疑似")
        obj = cc.stix_like_asset(a, org_names=("XX集团",))
        self.assertEqual(obj["cybercensus:confidence"], "suspected")
        self.assertEqual(obj["relationship"]["strength"], "medium")

    def test_jsonl_export_count_and_content(self):
        assets = [_mk_asset(), _mk_asset(confidence="存疑", host="x.y.com")]
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "stix.jsonl")
            n = cc.export_stix_jsonl(assets, path, org_names=("XX集团",))
            self.assertEqual(n, 2)
            with open(path, encoding="utf-8") as f:
                lines = [json.loads(l) for l in f if l.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["observations"]["host"], "oa.example.com")

    def test_no_org_names_no_relationship(self):
        obj = cc.stix_like_asset(_mk_asset(), org_names=())
        self.assertNotIn("relationship", obj)


class TestIPv6Passive(unittest.TestCase):
    def test_resolve_aaaa_filters_v4(self):
        import socket
        all_ips = cc.resolve_a("localhost")
        v6 = set()
        try:
            for info in socket.getaddrinfo("localhost", None, socket.AF_INET6):
                v6.add(info[4][0])
        except Exception:
            pass
        # 冒号判别与 AF_INET6 集合一致
        self.assertEqual({ip for ip in all_ips if ":" in ip}, v6)

    def test_dns_records_has_aaaa_key(self):
        r = cc.dns_records("example.invalid")
        self.assertIn("AAAA", r)
        self.assertIn("A", r)

    def test_asset_has_ipv6_slot(self):
        a = cc.Asset("h.com")
        self.assertEqual(a.ipv6, set())
        a.ipv6.add("2001:db8::2")
        d = a.to_dict()
        self.assertEqual(d["ipv6"], ["2001:db8::2"])

    def test_merge_assets_merges_ipv6(self):
        a, b = cc.Asset("h.com"), cc.Asset("h.com")
        a.ipv6.add("2001:db8::1")
        b.ipv6.add("2001:db8::2")
        cc._merge_assets(a, b)
        self.assertEqual(a.ipv6, {"2001:db8::1", "2001:db8::2"})


class TestFingerprintExternal(unittest.TestCase):
    def _write_fp(self, td, data):
        p = os.path.join(td, "fp.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        return p

    def setUp(self):
        # 保存/还原内置指纹，防测试污染
        self._tm = list(cc.TECH_MARKERS)
        self._rt = dict(cc.RISKY_TECH)

    def tearDown(self):
        cc.TECH_MARKERS[:] = self._tm
        cc.RISKY_TECH.clear()
        cc.RISKY_TECH.update(self._rt)

    def test_load_new_fingerprint(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._write_fp(td, {"fingerprints": [
                {"name": "MyTestFp", "markers": ["mytestfp-marker"],
                 "risky": "测试风险"}]})
            cc.load_fingerprints(p)
        names = [m[0] for m in cc.TECH_MARKERS]
        self.assertIn("MyTestFp", names)
        self.assertIn("MyTestFp", cc.RISKY_TECH)

    def test_load_overrides_builtin(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._write_fp(td, {"fingerprints": [
                {"name": "Nginx", "markers": ["nginx-special-marker"]}]})
            cc.load_fingerprints(p)
        d = dict(cc.TECH_MARKERS)
        self.assertEqual(d["Nginx"], ["nginx-special-marker"])
        # Nginx 只出现一次（覆盖而非追加）
        self.assertEqual([m[0] for m in cc.TECH_MARKERS].count("Nginx"), 1)

    def test_load_disabled_entry_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._write_fp(td, {"fingerprints": [
                {"name": "DisabledFp", "markers": ["x"], "disable": True}]})
            cc.load_fingerprints(p)
        self.assertNotIn("DisabledFp", [m[0] for m in cc.TECH_MARKERS])

    def test_load_bad_entries_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._write_fp(td, {"fingerprints": [
                {"name": "", "markers": ["x"]},          # 空名
                {"name": "NoMarks"},                      # 无特征
                {"name": "Ok1", "markers": ["ok1m"]},
                "not-a-dict"]})
            cc.load_fingerprints(p)
        self.assertIn("Ok1", [m[0] for m in cc.TECH_MARKERS])

    def test_missing_file_falls_back(self):
        tm, rt = cc.load_fingerprints(os.path.join(tempfile.gettempdir(),
                                                   "no-such-fp-x.json"))
        self.assertEqual(tm, cc.TECH_MARKERS)

    def test_repo_fingerprint_json_valid(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        p = os.path.join(root, "fingerprint.json")
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
        self.assertIsInstance(data.get("fingerprints"), list)
        for it in data["fingerprints"]:
            self.assertIn("name", it)
            self.assertTrue(it.get("markers"))


if __name__ == "__main__":
    unittest.main()
