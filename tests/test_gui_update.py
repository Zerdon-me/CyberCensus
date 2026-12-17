# -*- coding: utf-8 -*-
"""GUI 一键更新链路测试（离线部分固化）：SHA 校验逻辑 + bat 生成 + 检查更新函数。"""
import hashlib
import io
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.argv = ["cybercensus.py"]
import cybercensus as cc  # noqa: E402


def test_verify_sha256_sums():
    tmp = tempfile.gettempdir()
    fake = os.path.join(tmp, "_cc_sha_test.bin")
    with open(fake, "wb") as f:
        f.write(b"A" * 1024)
    good = hashlib.sha256(b"A" * 1024).hexdigest()
    assert cc.verify_sha256_sums(fake, "%s  _cc_sha_test.bin\n" % good) is True
    assert cc.verify_sha256_sums(fake, "%s  _cc_sha_test.bin\n" % ("0" * 64)) is False
    assert cc.verify_sha256_sums(fake, "nothing") is None


def test_apply_windows_update_exe():
    tmp = tempfile.mkdtemp()
    exe = os.path.join(tmp, "CyberCensus.exe")
    open(exe, "wb").write(b"MZ-old")
    pkg = os.path.join(tmp, "pkg.exe")
    open(pkg, "wb").write(b"MZ-new")
    ok, msg = cc.apply_windows_update(pkg, exe)
    assert ok
    bat = open(msg, encoding="gbk").read()
    assert "waitloop" in bat and "tasklist" in bat and "start" in bat
    assert "robocopy" not in bat


def test_apply_windows_update_zip():
    import zipfile
    tmp = tempfile.mkdtemp()
    exe = os.path.join(tmp, "app", "CyberCensus.exe")
    os.makedirs(os.path.dirname(exe), exist_ok=True)
    open(exe, "wb").write(b"MZ-old")
    zp = os.path.join(tmp, "pkg.zip")
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("CyberCensus/CyberCensus.exe", b"MZ-new")
        z.writestr("CyberCensus/README.md", b"# new")
    ok, msg = cc.apply_windows_update(zp, exe)
    assert ok
    bat = open(msg, encoding="gbk").read()
    assert "robocopy" in bat and "_update_old_tmp" in bat and "ren " in bat
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_verify_sha256_sums()
    test_apply_windows_update_exe()
    test_apply_windows_update_zip()
    print("test_gui_update OK")
