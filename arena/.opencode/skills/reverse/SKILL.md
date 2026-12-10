---
name: reverse
description: REVERSE 打法 —— ELF 静态分析、capstone/pyelftools、控制流平坦化、SMC、UPX 脱壳（Unicorn 模拟）、TEA/校验还原。
license: 仅限授权练习
metadata:
  author: cf-orchestrator
  version: "1.0"
---

# REVERSE 打法

## 一、基本信息

```python
from elftools.elf.elffile import ELFFile
with open(p,"rb") as f:
    e=ELFFile(f)
    print(hex(e.header.e_entry))
    for s in e.iter_sections():
        if s.name in (".text",".rodata",".data"):
            print(s.name, hex(s["sh_addr"]), hex(s["sh_offset"]), s.data_size)
```

**main 地址**：入口 `_start` 里 `mov rdi, 0x401xxx; call __libc_start_main`，那个立即数就是 main。

反汇编：

```python
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
md=Cs(CS_ARCH_X86,CS_MODE_64)
for ins in md.disasm(text, base):
    print(f"{ins.address:06x}: {ins.mnemonic:8} {ins.op_str}")
```

## 二、常见混淆

### 控制流平坦化
特征：`cmp edx, N; jmp qword ptr [rdx*8 + table]`。
- 解析 table（N+1 个 8 字节地址）→ 得到每个 state 的处理块。
- 按 state 常量把块串起来，还原顺序。
- 典型状态：init / strlen 校验 / 拷贝输入 / 每字符变换 / 比较 / 自增 / 成功 / 失败。

### SMC（自修改代码）
- 常见字符串提示：`SMCBLOB1 len=052 key=5b off=000020a0`。
- 读出 blob，按 key XOR 解密，再反汇编：
  ```python
  blob = bytes(b ^ 0x5b for b in data[0x20a0:0x20a0+0x34])
  ```
- 逆校验：`input[i] = ((expected[i] - C(i)) & 0xff) ^ table[i]`。

### UPX 脱壳（无 upx.exe / 无 WSL 时）
两条路：
1. 解析 `PackHeader`（文件尾部 32 字节，method 2 = NRV2B）+ `overlay_offset` → `l_info/p_info/b_info`，自己解 NRV2B；
2. **Unicorn 模拟 stub**（实测可行）：
   - 按 packed ELF 的 PT_LOAD 映射内存；
   - 构造带 **auxv** 的 Linux 初始栈（缺 auxv 会走错分支）；
   - hook `syscall`，模拟 open/read/mmap/mprotect/readlink；`/proc/self/exe` 用文件本身代替；
   - stub 解压完准备打开 ld-linux 时停下，dump 出解压后的 PT_LOAD（原始程序在 `0x400000..`）。
3. 对 dump 出来的程序重新反汇编。

### TEA/XTEA
见 `crypto` 技能；REVERSE 里常是逐字节 TEA 或分组 TEA + 比较表。

## 三、把校验变成方程

- 逐字节独立：`input[i] = f(expected[i], i, table[i])`。
- 可逆轮函数：从目标值逆推。
- 复杂约束：`z3-solver`。

## 四、本机工具

`capstone`、`pyelftools` 已装；可 `pip install unicorn z3-solver pwntools`。
Windows 不能直接跑 Linux ELF，优先静态分析 / Unicorn 模拟。

## 输出

`FLAG: flag{...}` + 保护机制 + 校验逻辑 + 偏移/常量 + 复现脚本。
