# 本机 CTF 工具清单（agent 与人都照这份用）

> 生成于 2026-12-10。判断依据是**实测**：`_toolprobe.py` 扫了 51 个 python 库 + 93 个命令行。
> 结论先说：**库很全，命令缺一半**。缺的那一半以前让 agent 白掉步数（`command not found` → 换写法 → 再试），
> 这是「慢」和「不准」的主要成本，不是模型不行。

## 1. 结论速览

| 类别 | 状况 |
|---|---|
| python 库 | 29/51 直接可用，含 pwntools / z3 / gmpy2 / capstone / unicorn / frida / pefile / scapy / cv2 |
| 系统命令 | 22/93 —— `file` `unzip` `xxd` `openssl` `7z` `exiftool` `tshark` `jq` `nmap` `nc` **全没有** |
| 补救 | ① Git 自带的那批（file/unzip/xxd/openssl/base64/zipinfo/sed/awk/grep/ssh）已加进 agent 的 PATH；② 新增 `ctfkit` 覆盖隐写/取证/压缩包/流量；③ 补装 8 个纯 python 库 |

## 2. 已自动加进 PATH（agent 子进程生效）

`C:\Program Files\Git\usr\bin` —— 这里有 `file 5.47`、`unzip 6.00`、`xxd`、`openssl 3.5.6`、
`base64/od/md5sum/sha1sum/sha256sum/sha512sum`、`zipinfo`、`gzip/bzip2/tar`、`sed/awk/grep/find`、
`perl`、`gpg`、`ssh/scp`、`strace`、`less`、`vim`。
`C:\ctf_arena\bin` —— 本项目的 `ctfkit`。
实现：`tools/ctfdata.py` 的 `env_with_tools()`，被 `ask_argv()`（对话页）和
`tools/pipeline.py` 的 `_run_opencode()`（流水线）共用。

## 3. ctfkit —— 补 Windows 真缺的那些

`python C:\ctf_arena\bin\ctfkit.py <子命令>`，或直接 `ctfkit <子命令>`（同目录有 `ctfkit.cmd`）。

| 子命令 | 干什么 | 顶替谁 |
|---|---|---|
| `file a.bin` | 魔数识别（30 种）+ 大小 + sha256 | `file` |
| `hex a.bin 128` | 前 N 字节 hexdump | `xxd` |
| `str a.bin 6` | 可打印字符串 | `strings` |
| `hash 明文\|文件` | md5/sha1/sha256/sha512/crc32 | `hashid`+`hashcat` 起步 |
| `exif a.jpg` | EXIF/GPS 全字段 | `exiftool` |
| `png a.png` | PNG 块结构 + IEND 后追加数据（自动另存 `.tail`） | `pngcheck`+`binwalk` 尾部 |
| `lsb a.png 0` | LSB 最低位提取，给 hex + 可打印视图 + 长串片段 | `zsteg`/`stegsolve` |
| `qr a.png` | 二维码解码（cv2） | `zbarimg` |
| `carve a.bin` | 扫内嵌 zip/png/jpg/rar/7z/pdf/gz 并导出 | `binwalk -e`/`foremost` |
| `zip a.zip [out]` | 列目录 / 解压 | `unzip`（带密码也行） |
| `7z a.7z [out]` | py7zr 解压 | `7z x` |
| `rar a.rar [out]` | rarfile 解压 | `unrar x` |
| `pcap a.pcap` | 协议统计 + 会话 top + HTTP/Auth/flag 明文 | `tshark` 常用一句 |
| `tail a.png 64` | 看尾部字节 | `tail -c` |
| `b64 / b64d` | base64 编 / 解 | `base64` |

实测（`_t\a.zip`，128 B，内含 `flag.txt`）：`file` 认出 `zip`、`zip` 列出 14 B 条目、`hash` 出五算法、
`str` 出 `flag{test_kit}`、`hex`/`tail` 正常。

## 4. 本轮补装的库

`scapy`（pcap 全功能）`qrcode` `stegano`(LSB) `hashid` `oletools`(宏/msi) `xxhash`
`matplotlib`(频率图/波形图) `soundfile`(音频隐写读样本)。

## 5. 仍然没有的（真需要再装，别提前折腾）

`radare2` `rizin` `angr` `ghidra` `jadx/apktool`(有 java21，要 jar) `hashcat` `john`
`nmap` `nc/socat` `tshark` `binwalk` `exiftool` `zsteg` `steghide` `sage`。
替代路径都写在 agent 的「工具速查」卡片里，够用；真遇到 PWN 深水区再装 `pwntools+gdb` 的增强（已有）。

## 6. 为什么这会让解题更快更准（不是玄学）

1. **少掉空转**：以前 `unzip`/`file`/`xxd` 一敲就 `not found`，agent 会换 2–3 种写法确认，白烧 3–6 步上下文。
2. **少一次误判**：隐写题第一步就是 `file`/`png`/`lsb`；没有工具时模型容易直接「读字节猜」，或把 base64 当 LSB。
3. **少一轮模型调用**：命令直接跑通 = 一次 tool call；跑不通 = tool call + 报错 + 改写法 + 再跑，token 翻倍。
4. **口径统一**：同一份清单写进 6 个 agent，比每个 agent 自己试出来的「这台机器上啥能用」更稳。

## 7. 自检命令

```bash
ctfkit file ctfkit.py        # 认 python 源码
ctfkit hash abc              # 五算法
file --version               # Git 版 file
unzip -v | head -2
openssl version
python -c "import scapy.all, cv2, z3, pwn; print('libs ok')"
```