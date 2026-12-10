# -*- coding: utf-8 -*-
"""一键摘掉液态玻璃皮肤，恢复控制台原来的浅色外观。

用法：python -X utf8 tools\\glass_off.py   （然后重启 webui）
皮肤是纯附加样式，删除后功能与数据完全不受影响。
"""
import io
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
TARGETS = [os.path.join(HERE, "webui.py"), os.path.join(HERE, "ctf_ui.py")]
MARK = re.compile(r"/\* ===== lg-skin v\d ===== \*/.*?(?=</style>)", re.S)

for P in TARGETS:
    s = io.open(P, encoding="utf-8").read()
    n0 = len(s)
    s = MARK.sub("", s)
    s = s.replace('\n<div class="aurora" aria-hidden="true"></div>\n', "\n")
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print(os.path.basename(P), "减少", n0 - len(s), "字节")

print("已摘除皮肤，重启 webui 生效。")