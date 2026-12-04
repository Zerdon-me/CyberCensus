# -*- coding: utf-8 -*-
"""v0.20 改进测试：IP 段范围输入 / 筛选器模式 / 服务版本识别 / 新被动子域源。"""
import argparse
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cybercensus as cc


class TestIpRange(unittest.TestCase):
    def test_full_range(self):
        ips, err = cc.expand_ip_range("1.1.1.10-20")
        self.assertIsNone(err)
        self.assertEqual(ips, ["1.1.1.%d" % i for i in range(10, 21)])

    def test_last_octet_over_255(self):
        # 1.1.1.1-256 = 从起始 IP 起共 256 个（跨过 255 自然进位）
        ips, err = cc.expand_ip_range("1.1.1.1-256")
        self.assertIsNone(err)
        self.assertEqual(len(ips), 256)
        self.assertEqual(ips[0], "1.1.1.1")
        self.assertEqual(ips[254], "1.1.1.255")
        self.assertEqual(ips[255], "1.1.2.0")

    def test_full_start_end(self):
        ips, err = cc.expand_ip_range("10.0.0.1-10.0.0.3")
        self.assertIsNone(err)
        self.assertEqual(ips, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])

    def test_reversed_range_swapped(self):
        ips, err = cc.expand_ip_range("1.1.1.20-10")
        self.assertIsNone(err)
        self.assertEqual(len(ips), 11)

    def test_too_large_rejected(self):
        ips, err = cc.expand_ip_range("1.1.1.1-1.2.1.1")
        self.assertIsNone(ips)
        self.assertIn("4096", err)

    def test_bad_input(self):
        self.assertIsNone(cc.expand_ip_range("1.1.1.1-abc")[0])
        self.assertIsNone(cc.expand_ip_range("hello")[0])

    def test_classify_and_add(self):
        self.assertEqual(cc.classify_target("1.1.1.10-20"), "iprange")
        self.assertEqual(cc.classify_target("1.1.1.1"), "ip")
        ips = set()
        self.assertIsNone(cc._add_ip_target(ips, "10.0.0.5-8"))
        self.assertEqual(ips, {"10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"})


class TestBannerVersion(unittest.TestCase):
    def test_openssh(self):
        self.assertEqual(cc._banner_version("SSH-2.0-OpenSSH_7.4p1 Ubuntu"),
                         "OpenSSH 7.4")

    def test_nginx(self):
        self.assertEqual(cc._banner_version("nginx/1.24.0"), "nginx 1.24.0")

    def test_redis(self):
        v = cc._banner_version("-ERR unknown command\r\n$6\r\nserver\r\nredis_version:6.2.6")
        self.assertIn("Redis", v)

    def test_mysql_banner(self):
        v = cc._banner_version("5.7.40-log MySQL Community Server")
        self.assertIn("MySQL 5.7.40", v)

    def test_unrecognized(self):
        self.assertEqual(cc._banner_version("hello world"), "")
        self.assertEqual(cc._banner_version(""), "")


class TestScopeCheck(unittest.TestCase):
    def _args(self, tmp):
        p = os.path.join(tmp, "list.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("# 注释行\n"
                    "https://www.org.gov.cn\n"
                    "oa.orgunit.com\n"
                    "unrelated.example.org\n")
        return argparse.Namespace(scope_file=p, scope=[], out=tmp)

    def test_classify_uses_anchor_domains_not_the_list(self):
        # 关键：基准是锚点域名（公司资产），不是清单自身
        with tempfile.TemporaryDirectory() as td:
            path = cc.run_scope_check(self._args(td), domains=["org.gov.cn"])
            with open(path, encoding="utf-8-sig") as f:
                lines = [l.rstrip("\n") for l in f]
        self.assertEqual(len(lines), 4)   # 表头 + 3 行
        self.assertIn("www.org.gov.cn,,范围内,是", lines[1])
        self.assertIn("unrelated.example.org,,无关,否", lines[3])
        # oa.orgunit.com 与基准 org.gov.cn 不同域 → 无关（即使它在清单里）
        self.assertIn("oa.orgunit.com,,无关,否", lines[2])

    def test_similar_same_registrable(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "l.txt")
            with open(p, "w", encoding="utf-8") as f:
                f.write("api.org.gov.cn\n")   # 同可注册域 = 相似
            path = cc.run_scope_check(
                argparse.Namespace(scope_file=p, scope=[], out=td),
                domains=["www.org.gov.cn"])
            with open(path, encoding="utf-8-sig") as f:
                content = f.read()
        self.assertIn("相似", content)
        self.assertIn("疑似", content)

    def test_no_anchor_raises(self):
        args = argparse.Namespace(scope_file="", scope=[], out="x")
        with self.assertRaises(ValueError):
            cc.run_scope_check(args)

    def test_no_list_raises(self):
        args = argparse.Namespace(scope_file="", scope=[], out="x")
        with self.assertRaises(ValueError):
            cc.run_scope_check(args, domains=["org.gov.cn"])


class TestNewSubdomainSources(unittest.TestCase):
    def test_sources_registered(self):
        import inspect
        src = inspect.getsource(cc._gather_subdomain_sources)
        for name in ("crt.sh递归", "Anubis聚合"):
            self.assertIn(name, src)
        for fn in ("crtsh_recursive_subdomains", "anubis_subdomains",
                   "dns_reverse_subdomains"):
            self.assertTrue(hasattr(cc, fn), fn + " missing")

    def test_ptr_registry_exists(self):
        self.assertIsInstance(cc._PTR_SCAN_IPS, dict)

    def test_banner_version_table_nonempty(self):
        self.assertGreater(len(cc._BANNER_VERSION_RES), 10)


if __name__ == "__main__":
    unittest.main()
