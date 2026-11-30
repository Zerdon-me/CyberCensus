# -*- coding: utf-8 -*-
"""版本检查 / 新版下载辅助函数的单元测试。"""
import json
import os
import sys
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cybercensus as cc


class TestCompareVersions(unittest.TestCase):
    def test_newer(self):
        self.assertEqual(cc.compare_versions("0.18.0", "0.17.7"), 1)
        self.assertEqual(cc.compare_versions("v0.18.0", "0.17.7"), 1)
        self.assertEqual(cc.compare_versions("1.0.0", "0.99.99"), 1)

    def test_equal(self):
        self.assertEqual(cc.compare_versions("0.18.0", "v0.18.0"), 0)
        self.assertEqual(cc.compare_versions("0.18.0", "0.18.0"), 0)

    def test_older(self):
        self.assertEqual(cc.compare_versions("0.17.6", "0.17.7"), -1)

    def test_bad_input_treated_as_zero(self):
        self.assertEqual(cc.compare_versions("", "0.17.7"), -1)
        self.assertEqual(cc.compare_versions("abc", "abc"), 0)


class TestMergePackages(unittest.TestCase):
    def test_merge_dedup_keep_order(self):
        out = cc._merge_packages(
            {"a.zip": ["https://gh/a.zip"]},
            {"a.zip": ["https://gh/a.zip", "https://gc/a.zip"],
             "b.zip": ["https://gc/b.zip"]})
        self.assertEqual(out["a.zip"], ["https://gh/a.zip", "https://gc/a.zip"])
        self.assertEqual(out["b.zip"], ["https://gc/b.zip"])

    def test_empty(self):
        self.assertEqual(cc._merge_packages(None, {}), {})


class TestPackageMirrors(unittest.TestCase):
    PKGS = {
        "CyberCensus-win64.zip": ["gh-win64", "gc-win64"],
        "CyberCensus-win32.zip": ["gh-win32"],
        "CyberCensus-linux-x86_64.tar.gz": ["gh-linux"],
    }

    def test_exact_match(self):
        self.assertEqual(cc.package_mirrors(self.PKGS, "CyberCensus-win64.zip"),
                         ["gh-win64", "gc-win64"])

    def test_fuzzy_win32(self):
        self.assertEqual(cc.package_mirrors(self.PKGS, "CyberCensus-win32.zip"),
                         ["gh-win32"])

    def test_fuzzy_linux(self):
        self.assertEqual(cc.package_mirrors(self.PKGS, "linux.tar.gz"),
                         ["gh-linux"])

    def test_missing_returns_empty(self):
        self.assertEqual(cc.package_mirrors({}, "CyberCensus-win64.zip"), [])


class TestFetchLatestRelease(unittest.TestCase):
    def test_offline_returns_none(self):
        # 无网络环境返回 None 不抛异常（api 都指向不存在端口）
        orig = cc._RELEASE_APIS
        cc._RELEASE_APIS = ("https://127.0.0.1:1/none", "https://127.0.0.1:1/none2")
        try:
            self.assertIsNone(cc.fetch_latest_release(timeout=2))
        finally:
            cc._RELEASE_APIS = orig

    def test_gitcode_fallback_shape(self):
        # 模拟 GitCode 源返回：走通解析路径
        data = {
            "tag_name": "v0.99.0",
            "body": "notes",
            "assets": [
                {"name": "CyberCensus.exe", "browser_download_url": "u1"},
                {"name": "source.zip", "browser_download_url": "skip"},
            ],
        }
        orig = cc._RELEASE_APIS
        import urllib.request as _u

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(data).encode()

        cc._RELEASE_APIS = ("https://127.0.0.1:1/x",)
        try:
            with unittest.mock.patch.object(_u, "urlopen", return_value=FakeResp()):
                rel = cc.fetch_latest_release(timeout=2)
        finally:
            cc._RELEASE_APIS = orig
        self.assertEqual(rel["version"], "0.99.0")
        self.assertIn("CyberCensus.exe", rel["packages"])


if __name__ == "__main__":
    unittest.main()
