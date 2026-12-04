# -*- coding: utf-8 -*-
"""v0.19.0 改进的单元测试：同IP邻居验证 / 敏感文件校验器 / UDP 探测。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cybercensus as cc


class TestSensitiveFileCheckers(unittest.TestCase):
    def test_doc_ole_magic(self):
        self.assertTrue(cc._chk_doc(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"x" * 2048))
        self.assertFalse(cc._chk_doc(b"PK\x03\x04" + b"x" * 2048))

    def test_docx_ooxml(self):
        data = b"PK\x03\x04" + b"word/document.xml" + b"x" * 3000
        self.assertTrue(cc._chk_docx(data))
        # 普通 zip（无 word/xl/ppt 前缀）不算文档
        self.assertFalse(cc._chk_docx(b"PK\x03\x04" + b"random/" + b"x" * 3000))

    def test_pdf(self):
        self.assertTrue(cc._chk_pdf(b"%PDF-1.7" + b"x" * 1024))
        self.assertFalse(cc._chk_pdf(b"<html>404</html>"))

    def test_7z_and_gz(self):
        self.assertTrue(cc._chk_7z(b"7z\xbc\xaf\x27\x1c" + b"x" * 2048))
        self.assertTrue(cc._chk_gz(b"\x1f\x8b" + b"x" * 1024))

    def test_bak_sql_content(self):
        self.assertTrue(cc._chk_bak(b"CREATE TABLE t (a int);" + b"x" * 1024))
        self.assertFalse(cc._chk_bak(b"<html>404</html>"))

    def test_dump_variants(self):
        self.assertTrue(cc._chk_dump(b"-- MySQL dump 10.13\n" + b"x" * 1024))
        self.assertTrue(cc._chk_dump(b"PGDMP" + b"x" * 100))
        self.assertTrue(cc._chk_dump(b"SQLite format 3\x00" + b"x" * 100))

    def test_mdb_sqlite(self):
        self.assertTrue(cc._chk_mdb(b"SQLite format 3\x00" + b"y" * 200))
        self.assertTrue(cc._chk_mdb(b"Standard Jet DB" + b"y" * 200))

    def test_dirlist(self):
        self.assertTrue(cc._chk_dirlist(b"<h1>Index of /old/</h1>"))
        self.assertFalse(cc._chk_dirlist(b"<html><body>404</body></html>"))

    def test_sensitive_paths_extended(self):
        paths = [p for p, _, _ in cc.SENSITIVE_PATHS]
        # 新增的备份/数据库/编辑器残留都在
        for want in ("/database.sql", "/dump.sql", "/index.php.bak",
                     "/.index.php.swp", "/backup/", "/old/", "/db.sqlite",
                     "/web.config.bak", "/backup.tar.gz", "/.bash_history"):
            self.assertIn(want, paths)
        # 每个条目都有可调用校验器
        for p, name, chk in cc.SENSITIVE_PATHS:
            self.assertTrue(callable(chk), "checker missing for %s" % p)

    def test_udp_payloads(self):
        for p in (53, 123, 161, 137, 1900, 5353, 69, 5060):
            self.assertIsInstance(cc._udp_payload(p), bytes)
        self.assertIsNone(cc._udp_payload(80))
        self.assertIsNone(cc._udp_payload(443))

    def test_udp_label(self):
        lbl = cc._udp_label(1900, b"HTTP/1.1 200 OK\r\nSERVER: Linux/2.0 UPnP/1.0\r\n\r\n")
        self.assertIn("SSDP", lbl)
        self.assertIn("Linux", lbl)
        self.assertEqual(cc._udp_label(161, b"public"), "SNMP")

    def test_udp_probe_silent_port(self):
        # 本机不存在的服务端口：静默返回空（无响应≠关闭）
        self.assertEqual(cc.udp_probe("127.0.0.1", 50000, timeout=0.4), "")


class TestIpNeighborVerify(unittest.TestCase):
    """同 IP 邻居必须互证才入台账。"""

    def _mk_engine(self, probe=True):
        import argparse
        eng = cc.Engine.__new__(cc.Engine)   # 跳过 __init__ 重量级准备
        eng.args = argparse.Namespace(no_probe=not probe, threads=5)
        eng.names = ["某目标单位"]
        eng.anchor = {"orgs": set(), "domains": set(), "ips": set(),
                      "weak_domains": set(), "asns": set()}
        eng.domains = set()
        eng.assets = {}
        eng.risk_hints = []
        eng.source_stats = {}        # add_asset 的来源统计需要
        eng._ip_neighbors = [
            ("neighbor.com", "1.2.3.4", "rapiddns"),
            ("real-target.com", "1.2.3.4", "reverse-ip"),
        ]
        return eng

    def test_passive_mode_no_assets_only_hints(self):
        eng = self._mk_engine(probe=False)
        eng.verify_ip_neighbors()
        self.assertEqual(len(eng.assets), 0)
        # 线索进了 risk_hints 供人工翻
        self.assertTrue(any("同IP邻居" in k for k, _ in eng.risk_hints))

    def test_verified_neighbor_becomes_asset_with_source(self):
        eng = self._mk_engine(probe=True)
        eng._verify_candidate_domain = lambda name, host: host == "real-target.com"
        eng.verify_ip_neighbors()
        keys = list(eng.assets.keys())
        self.assertEqual(len(keys), 1)
        a = eng.assets[keys[0]]
        self.assertIn("ip-neighbor", ",".join(sorted(a.source)))
        self.assertEqual(a.ip, "1.2.3.4")

    def test_unverified_neighbors_stay_out(self):
        eng = self._mk_engine(probe=True)
        eng._verify_candidate_domain = lambda name, host: False
        eng.verify_ip_neighbors()
        self.assertEqual(len(eng.assets), 0)

    def test_no_neighbors_noop(self):
        eng = self._mk_engine(probe=True)
        eng._ip_neighbors = []
        eng.verify_ip_neighbors()   # 不应抛异常


if __name__ == "__main__":
    unittest.main()
