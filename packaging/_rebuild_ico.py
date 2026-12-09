# -*- coding: utf-8 -*-
"""重建 logo.ico：小帧（≤48px）用 BMP 格式（Windows 标题栏/任务栏兼容），
大帧（64/128/256）用 PNG 压缩。原 ico 全帧 PNG 导致 16px 解码失败显示蓝圈。
"""
import io
import struct

from PIL import Image

img = Image.open(r"E:\asm-tool\docs\logo.png").convert("RGBA")
sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128),
         (256, 256)]


def prep(size):
    im = img.copy()
    im.thumbnail(size, Image.LANCZOS)
    canvas = Image.new("RGBA", size, (0, 0, 0, 0))
    off = ((size[0] - im.width) // 2, (size[1] - im.height) // 2)
    canvas.alpha_composite(im, off)
    return canvas


def bmp_frame(im):
    w, h = im.size
    px = im.load()
    rows = []
    for y in range(h - 1, -1, -1):
        row = bytearray()
        for x in range(w):
            r, g, b, a = px[x, y]
            row += struct.pack("BBBB", b, g, r, a)
        rows.append(bytes(row))
    xor = b"".join(rows)
    and_stride = ((w + 31) // 32) * 4
    and_mask = b"\x00" * (and_stride * h)
    header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0,
                         len(xor) + len(and_mask), 0, 0, 0, 0)
    return header + xor + and_mask


def png_frame(im):
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return buf.getvalue()


images, frames_meta = [], []
for size in sizes:
    im = prep(size)
    if size[0] <= 48:
        frame = bmp_frame(im)
    else:
        frame = png_frame(im)
    images.append(frame)
    frames_meta.append(size)

count = len(images)
out = struct.pack("<HHH", 0, 1, count)
off = 6 + 16 * count
body = b""
for (w, h), frame in zip(frames_meta, images):
    out += struct.pack("<BBBBHHII", w % 256, h % 256, 0, 0, 1, 32,
                       len(frame), off)
    body += frame
    off += len(frame)
out += body
open(r"E:\asm-tool\docs\logo.ico", "wb").write(out)
print("ico rebuilt:", len(out), "bytes,", count, "frames")

# 校验
data = open(r"E:\asm-tool\docs\logo.ico", "rb").read()
cnt = int.from_bytes(data[4:6], "little")
off = 6
for i in range(cnt):
    w, hh, _c, _r, _p, _b, size, offset = struct.unpack(
        "<BBBBHHII", data[off:off + 16])
    frame = data[offset:offset + size]
    print("frame %d: %dx%d PNG=%s" % (i, w or 256, hh or 256,
                                      frame[:4] == b"\x89PNG"))
    off += 16
