#!/usr/bin/env python3
"""从 mac 版图标源生成 Windows 用的 app.ico（保持与 mac 完全一致）。

复用 make_app_icon.py 的绘制函数，只是换成 Windows ICO 容器：
ICO 里打包 16/32/48/64/128/256 六个尺寸，覆盖任务栏小图标到资源管理器大图标。

用法：python3 make_windows_icon.py
产出：tunnel/app/win/app.ico
"""
import io
import os
import struct
import sys

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from make_app_icon import draw  # noqa: E402  mac 版图标绘制函数，唯一真源

OUT_DIR = os.path.join(HERE, "app", "win")
ICO = os.path.join(OUT_DIR, "app.ico")
SIZES = (16, 32, 48, 64, 128, 256)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    # ICO 容器：Vista+ 允许目录项里直接放 PNG（比 BMP 小很多，且带 alpha）。
    # 手工组装，避免 Pillow 的 sizes/append_images 在不同版本行为不一致。
    blobs = []
    for sz in SIZES:
        buf = io.BytesIO()
        draw(sz).save(buf, format="PNG", optimize=True)
        blobs.append(buf.getvalue())

    header = struct.pack("<HHH", 0, 1, len(SIZES))  # reserved, type=icon, count
    offset = 6 + 16 * len(SIZES)
    entries = b""
    for sz, blob in zip(SIZES, blobs):
        dim = 0 if sz == 256 else sz  # 0 表示 256
        entries += struct.pack(
            "<BBBBHHII",
            dim, dim, 0, 0,          # width, height, colorCount, reserved
            1, 32,                   # planes, bits-per-pixel
            len(blob), offset,       # size, offset
        )
        offset += len(blob)

    with open(ICO, "wb") as f:
        f.write(header + entries + b"".join(blobs))
    print("生成:", ICO, os.path.getsize(ICO), "bytes", "| 尺寸:", list(SIZES))


if __name__ == "__main__":
    main()
