#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""doctor.py — 环境自检（通用，与平台无关）

用法：
    python tools/doctor.py            # 完整自检
    python tools/doctor.py --json     # 机器可读输出

输出：Python 版本、库可用性、外部工具可用性、缺失清单。
开工前跑一次，比事后猜快得多。
"""
import sys, shutil, json, importlib

LIBS = {
    # ---- 基础 ----
    "requests":   ("基础", "HTTP 请求"),
    "bs4":        ("基础", "HTML 解析"),
    "lxml":       ("基础", "XML/HTML 解析"),
    # ---- 图像 ----
    "PIL":        ("图像", "图像处理"),
    "numpy":      ("图像", "数值运算"),
    "cv2":        ("图像", "OpenCV"),
    "exifread":   ("图像", "EXIF 读取"),
    "piexif":     ("图像", "EXIF 读写"),
    "stegano":    ("图像", "LSB 隐写"),
    "pytesseract":("图像", "OCR（需 tesseract）"),
    "ddddocr":    ("图像", "验证码识别"),
    # ---- 压缩 ----
    "py7zr":      ("压缩", "7z 解压"),
    "zipfile":    ("压缩", "zip（内置）"),
    "rarfile":    ("压缩", "rar（需 unrar）"),
    # ---- 密码学 ----
    "Crypto":     ("密码学", "pycryptodome"),
    "gmpy2":      ("密码学", "大整数"),
    "z3":         ("密码学", "约束求解 ★"),
    "sympy":      ("密码学", "符号计算"),
    # ---- 逆向 ----
    "pwn":        ("逆向", "pwntools"),
    "capstone":   ("逆向", "反汇编"),
    "keystone":   ("逆向", "汇编"),
    "unicorn":    ("逆向", "模拟执行"),
    "frida":      ("逆向", "动态插桩"),
    # ---- 其他 ----
    "pandas":     ("其他", "数据处理"),
    "scipy":      ("其他", "科学计算"),
}

CMDS = {
    "python":    ("基础", ""),
    "pip":       ("基础", ""),
    "git":       ("基础", ""),
    # 逆向
    "objdump":   ("逆向", "反汇编"),
    "nm":        ("逆向", "符号表"),
    "strings":   ("逆向", "字符串提取"),
    "gdb":       ("逆向", "调试器"),
    "r2":        ("逆向", "radare2"),
    "jadx":      ("逆向", "APK 反编译"),
    "apktool":   ("逆向", "APK 资源"),
    # 压缩
    "7z":        ("压缩", "7-Zip"),
    "unrar":     ("压缩", "RAR 解压"),
    # 取证
    "binwalk":   ("取证", "固件/隐写扫描"),
    "exiftool":  ("取证", "元数据"),
    "foremost":  ("取证", "文件雕刻"),
    "tshark":    ("取证", "流量分析"),
    "volatility3":("取证", "内存取证"),
    # 图像/媒体
    "tesseract": ("图像", "OCR 引擎"),
    "ffmpeg":    ("媒体", "音视频"),
    "steghide":  ("图像", "隐写"),
    "zsteg":     ("图像", "PNG/BMP 隐写"),
    # Web
    "sqlmap":    ("Web", "SQL 注入"),
    "curl":      ("Web", "HTTP 客户端"),
}


def check_libs():
    rows = []
    for mod, (cat, desc) in sorted(LIBS.items()):
        try:
            importlib.import_module(mod)
            ok = True
        except Exception:
            ok = False
        rows.append({"kind": "lib", "name": mod, "cat": cat, "desc": desc,
                     "ok": ok, "ver": _ver(mod)})
    return rows


def _ver(mod):
    try:
        m = importlib.import_module(mod)
        return getattr(m, "__version__", "") or ""
    except Exception:
        return ""


def check_cmds():
    rows = []
    for c, (cat, desc) in sorted(CMDS.items()):
        p = shutil.which(c)
        rows.append({"kind": "cmd", "name": c, "cat": cat, "desc": desc,
                     "ok": bool(p), "path": p or ""})
    return rows


def main():
    if "--json" in sys.argv:
        print(json.dumps({"python": sys.version, "rows": check_libs() + check_cmds()},
                         ensure_ascii=False, indent=2))
        return 0

    print("=" * 62)
    print("环境自检")
    print("=" * 62)
    print(f"Python {sys.version.split()[0]}  @ {sys.executable}")
    print()

    rows = check_libs() + check_cmds()
    cats = []
    for r in rows:
        if r["cat"] not in cats:
            cats.append(r["cat"])

    missing = []
    for cat in cats:
        print(f"--- {cat} ---")
        for r in [x for x in rows if x["cat"] == cat]:
            mark = "OK " if r["ok"] else " --"
            extra = (" " + r["ver"]) if r.get("ver") else ""
            print(f" {mark} {r['name']:<14} {r['desc']}{extra}")
            if not r["ok"]:
                missing.append(r["name"])
        print()

    total = len(rows)
    ok = sum(1 for r in rows if r["ok"])
    print("=" * 62)
    print(f"可用 {ok}/{total}")
    if not missing:
        print("全部可用。")
        return 0

    print(f"缺失：{', '.join(missing)}")
    print()

    # pip 包名映射（模块名 → PyPI 包名）
    PIP_NAME = {
        "Crypto": "pycryptodome", "PIL": "pillow", "bs4": "beautifulsoup4",
        "z3": "z3-solver", "cv2": "opencv-python", "pwn": "pwntools",
        "skimage": "scikit-image", "lxml": "lxml",
    }
    # winget 包 id 映射（命令名 → winget id），None 表示 winget 无此包
    WINGET_ID = {
        "7z": "7zip.7zip",
        "tesseract": "UB-Mannheim.TesseractOCR",
        "exiftool": "OliverBetz.ExifTool",
        "r2": "radare.radare2",
        "jadx": "skylot.jadx",
        "tshark": "WiresharkFoundation.Wireshark",
        "gdb": "BrechtSanders.WinLibs.POSIX.UCRT",
        "unrar": None,          # 需手动装 WinRAR
        "binwalk": None,        # pip 装：pip install binwalk
        "foremost": None,
        "volatility3": None,    # pip 装
        "steghide": None,
        "zsteg": None,          # Ruby gem
        "apktool": None,        # 手动下载 jar
    }

    pip_need = [PIP_NAME.get(m, m) for m in missing if m in LIBS]
    if "binwalk" in missing:
        pip_need.append("binwalk")
    if "volatility3" in missing:
        pip_need.append("volatility3")
    if pip_need:
        print("  pip  : pip install " + " ".join(pip_need)
              + " -i https://mirrors.aliyun.com/pypi/simple/")

    winget_need = [WINGET_ID[m] for m in missing
                   if m in CMDS and WINGET_ID.get(m)]
    if winget_need:
        print("  winget: " + " ; ".join(f"winget install --id {w} -e" for w in winget_need))

    manual = [m for m in missing if m in CMDS and m not in WINGET_ID]
    if manual:
        print(f"  手动装 : {', '.join(manual)}（见 TOOLS.md 第四节）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
