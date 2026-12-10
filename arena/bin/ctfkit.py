# -*- coding: utf-8 -*-
"""ctfkit —— 补 Windows 上没有的那批 CTF 命令。

用法（bash / PowerShell 都行，bin 在 PATH 里时可直接写 ctfkit）：
  ctfkit file   a.bin            # 魔数识别 + 大小 + sha256
  ctfkit hex    a.bin 128        # 前 128 字节 hexdump
  ctfkit str    a.bin 6          # 可打印字符串（最短 6）
  ctfkit b64    a.txt            # base64 编码；b64d 解码
  ctfkit hash   hello            # md5/sha1/sha256/sha512/crc32
  ctfkit exif   a.jpg            # EXIF / GPS
  ctfkit lsb    a.png 1          # LSB 最低位提取（打印可打印串）
  ctfkit png    a.png            # PNG 块结构 + 尾部追加数据检查
  ctfkit qr     a.png            # 二维码解码
  ctfkit carve  a.bin            # 抠出内嵌 zip/png/jpg/rar/7z 到同目录
  ctfkit zip    a.zip [out]      # 列目录；带 out 则解压
  ctfkit 7z     a.7z  [out]      # py7zr 解压
  ctfkit rar    a.rar [out]      # rarfile 解压
  ctfkit pcap   a.pcap           # 协议统计 + HTTP/Auth 明文
  ctfkit tail   a.png 64         # 看文件尾部 64 字节（判断是否追加了东西）

所有子命令都接受相对/绝对路径；输出一律 UTF-8。
"""
import hashlib
import io
import os
import sys
import zipfile

MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpg"),
    (b"GIF87a", "gif"), (b"GIF89a", "gif"),
    (b"BM", "bmp"),
    (b"RIFF", "riff(wav/avi/webp)"),
    (b"PK\x03\x04", "zip/jar/apk/docx"),
    (b"PK\x05\x06", "zip(empty)"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe(exe/dll)"),
    (b"\xca\xfe\xba\xbe", "macho/java-class"),
    (b"dex\n", "dex"),
    (b"%PDF", "pdf"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"\x03\x00\x00\x00\x00\x00\x00\x00", "可能是 pcapng 前导?"),
    (b"\xd4\xc3\xb2\xa1", "pcap(le)"), (b"\xa1\xb2\xc3\xd4", "pcap(be)"),
]


def _p(x):
    return os.path.abspath(os.path.expanduser(x))


def cmd_file(args):
    for a in args:
        p = _p(a)
        if not os.path.isfile(p):
            print("%s  <不存在>" % a)
            continue
        with open(p, "rb") as f:
            head = f.read(32)
        kind = ""
        for sig, name in MAGIC:
            if head.startswith(sig):
                kind = name
                break
        if not kind and head[:4] == b"\x0a\x0d\x0d\x0a":
            kind = "pcapng"
        h = hashlib.sha256()
        n = 0
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
                n += len(chunk)
        print("%-52s %9d  %-24s %s" % (os.path.basename(p), n, kind or "?",
                                       h.hexdigest()[:16]))


def cmd_hex(args):
    p = _p(args[0])
    n = int(args[1]) if len(args) > 1 else 128
    with open(p, "rb") as f:
        data = f.read(n)
    for off in range(0, len(data), 16):
        row = data[off:off + 16]
        hx = " ".join("%02x" % b for b in row)
        ch = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        print("%08x  %-47s  %s" % (off, hx, ch))


def cmd_str(args):
    p = _p(args[0])
    mn = int(args[1]) if len(args) > 1 else 6
    data = open(p, "rb").read()
    cur, out = [], []
    for b in data:
        if 32 <= b < 127:
            cur.append(chr(b))
        else:
            if len(cur) >= mn:
                out.append("".join(cur))
            cur = []
    if len(cur) >= mn:
        out.append("".join(cur))
    print("\n".join(out[:4000]))
    print("--- %d 条（最短 %d）" % (len(out), mn), file=sys.stderr)


def cmd_b64(args):
    data = open(_p(args[0]), "rb").read()
    import base64
    sys.stdout.write(base64.b64encode(data).decode())


def cmd_b64d(args):
    import base64
    s = "".join(open(_p(args[0]), encoding="utf-8", errors="replace").read().split())
    if len(args) > 1:
        s = "".join(args[1:])
    pad = "=" * (-len(s) % 4)
    out = base64.b64decode(s + pad)
    if len(args) > 1:
        sys.stdout.write(out.decode("utf-8", "replace"))
    else:
        open(_p(args[0]) + ".dec", "wb").write(out)
        print("-> %s.dec  %d bytes" % (_p(args[0]), len(out)))


def cmd_hash(args):
    s = args[0] if args else ""
    if os.path.isfile(_p(s)):
        data = open(_p(s), "rb").read()
        tag = "file"
    else:
        data = s.encode()
        tag = "str"
    import zlib
    print("%-8s %s" % ("input", s if tag == "str" else _p(s)))
    for name in ("md5", "sha1", "sha256", "sha512"):
        print("%-8s %s" % (name, hashlib.new(name, data).hexdigest()))
    print("%-8s %d" % ("crc32", zlib.crc32(data) & 0xFFFFFFFF))
    print("%-8s %d" % ("len", len(data)))


def cmd_exif(args):
    from PIL import Image, ExifTags
    im = Image.open(_p(args[0]))
    print("format=%s size=%s mode=%s" % (im.format, im.size, im.mode))
    ex = getattr(im, "getexif", lambda: None)()
    if not ex:
        print("(no exif)")
        return
    for k, v in ex.items():
        print("%-24s %s" % (ExifTags.TAGS.get(k, k), str(v)[:200]))


def cmd_lsb(args):
    from PIL import Image
    p = _p(args[0])
    bit = int(args[1]) if len(args) > 1 else 0
    im = Image.open(p).convert("RGB")
    w, h = im.size
    px = im.load()
    bits = []
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            bits += [(r >> bit) & 1, (g >> bit) & 1, (b >> bit) & 1]
    by = bytearray()
    for i in range(0, len(bits) - 7, 8):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i + j]
        by.append(v)
    raw = bytes(by)
    printable = "".join(chr(c) if 32 <= c < 127 else "." for c in raw[:400])
    print("图片 %dx%d，bit=%d，提取 %d 字节" % (w, h, bit, len(raw)))
    print("前 80 字节 hex:", raw[:80].hex())
    print("可打印视图:", printable)
    runs = [s for s in ("".join(chr(c) if 32 <= c < 127 else "\n" for c in raw)).split("\n") if len(s) >= 6]
    if runs:
        print("--- 可能是内容的片段（前 10 条）")
        for s in runs[:10]:
            print("  ", s[:160])


PNG_SIG = b"\x89PNG\r\n\x1a\n"


def cmd_png(args):
    import struct
    p = _p(args[0])
    data = open(p, "rb").read()
    if not data.startswith(PNG_SIG):
        print("不是 PNG")
        return
    off = 8
    print("%-8s %-10s %s" % ("offset", "type", "length"))
    while off + 8 <= len(data):
        ln = struct.unpack(">I", data[off:off + 4])[0]
        typ = data[off + 4:off + 8].decode("latin-1")
        print("%-8d %-10s %d" % (off, typ, ln))
        off += 12 + ln
        if typ == "IEND":
            break
    if off < len(data):
        tail = data[off:]
        print("\n!! IEND 之后还有 %d 字节追加数据：" % len(tail))
        print("   hex:", tail[:64].hex())
        print("   可打印:", "".join(chr(c) if 32 <= c < 127 else "." for c in tail[:120]))
        out = p + ".tail"
        open(out, "wb").write(tail)
        print("   已另存:", out)


def cmd_qr(args):
    import cv2
    img = cv2.imread(_p(args[0]))
    d = cv2.QRCodeDetector()
    txt, pts, _ = d.detectAndDecode(img)
    print(repr(txt) if txt else "(没解出二维码)")


CARVE = [(b"PK\x03\x04", "zip"), (PNG_SIG, "png"), (b"\xff\xd8\xff", "jpg"),
         (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"%PDF", "pdf"),
         (b"\x1f\x8b", "gz")]


def cmd_carve(args):
    p = _p(args[0])
    data = open(p, "rb").read()
    base = os.path.dirname(p)
    found = 0
    for sig, ext in CARVE:
        start = 0
        while True:
            i = data.find(sig, start)
            if i < 0:
                break
            start = i + 1
            if i == 0 and ext == "zip":
                pass
            out = os.path.join(base, "%s.%d.%s" % (os.path.basename(p), i, ext))
            open(out, "wb").write(data[i:])
            print("命中 %-4s @%-8d -> %s（尾部全部导出，请自行截断）" % (ext, i, out))
            found += 1
            if found > 20:
                return


def cmd_tail(args):
    p = _p(args[0])
    n = int(args[1]) if len(args) > 1 else 64
    data = open(p, "rb").read()
    tail = data[-n:]
    print("size=%d 尾部%d字节 hex: %s" % (len(data), n, tail.hex()))
    print("可打印:", "".join(chr(c) if 32 <= c < 127 else "." for c in tail))


def cmd_zip(args):
    p = _p(args[0])
    z = zipfile.ZipFile(p)
    out = _p(args[1]) if len(args) > 1 else ""
    if out:
        os.makedirs(out, exist_ok=True)
        z.extractall(out)
        print("解压 %d 个条目 -> %s" % (len(z.infolist()), out))
    else:
        for i in z.infolist():
            print("%10d  %s%s" % (i.file_size, i.filename, "  (dir)" if i.is_dir() else ""))
    z.close()


def cmd_7z(args):
    import py7zr
    p = _p(args[0])
    out = _p(args[1]) if len(args) > 1 else os.path.splitext(p)[0] + "_x"
    os.makedirs(out, exist_ok=True)
    with py7zr.SevenZipFile(p) as z:
        print("条目:", z.getnames()[:40])
        z.extractall(out)
    print("->", out)


def cmd_rar(args):
    import rarfile
    p = _p(args[0])
    out = _p(args[1]) if len(args) > 1 else os.path.splitext(p)[0] + "_x"
    os.makedirs(out, exist_ok=True)
    with rarfile.RarFile(p) as z:
        print("条目:", z.namelist()[:40])
        z.extractall(out)
    print("->", out)


def cmd_pcap(args):
    from scapy.all import rdpcap, IP, TCP, UDP, Raw
    p = _p(args[0])
    pk = rdpcap(p)
    print("包数", len(pk))
    proto, talk = {}, {}
    for x in pk:
        if IP in x:
            key = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(x[IP].proto, str(x[IP].proto))
            proto[key] = proto.get(key, 0) + 1
            t = "%s -> %s" % (x[IP].src, x[IP].dst)
            talk[t] = talk.get(t, 0) + 1
    print("协议:", proto)
    print("会话 top:")
    for t, c in sorted(talk.items(), key=lambda kv: -kv[1])[:10]:
        print("  %-40s %d" % (t, c))
    hits = 0
    for x in pk:
        if Raw in x:
            try:
                s = bytes(x[Raw]).decode("utf-8", "ignore")
            except Exception:
                continue
            if any(k in s for k in ("HTTP/1.", "GET ", "POST ", "Authorization", "flag", "password", "username")):
                print("---", x[IP].src if IP in x else "?", "->", x[IP].dst if IP in x else "?")
                print(s[:400].replace("\r\n", " | "))
                hits += 1
                if hits >= 12:
                    break


CMDS = {"file": cmd_file, "hex": cmd_hex, "str": cmd_str, "strings": cmd_str,
        "b64": cmd_b64, "b64d": cmd_b64d, "hash": cmd_hash, "exif": cmd_exif,
        "lsb": cmd_lsb, "png": cmd_png, "qr": cmd_qr, "carve": cmd_carve,
        "tail": cmd_tail, "zip": cmd_zip, "7z": cmd_7z, "rar": cmd_rar,
        "pcap": cmd_pcap}


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    sub = argv[1]
    fn = CMDS.get(sub)
    if not fn:
        print("未知子命令 %s；ctfkit --help 看清单" % sub)
        return 2
    try:
        fn(argv[2:])
    except Exception as exc:
        print("失败：%s: %s" % (type(exc).__name__, exc))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))