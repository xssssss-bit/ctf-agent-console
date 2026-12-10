---
name: misc
description: MISC 打法 —— 文件类型识别、编码链、图片/调色板/BMP 隐写、PNG 追加包、压缩包、二维码、音频与流量。
license: 仅限授权练习
metadata:
  author: cf-orchestrator
  version: "1.0"
---

# MISC 打法

## 一、先判断真实类型

```python
data = open(path, "rb").read()
print(data[:16].hex())
print([s for s in __import__("re").findall(rb"[ -~]{5,}", data)][:30])
```

看 magic：`PK\x03\x04`(zip)、`\x89PNG`、`BM`(bmp)、`RIFF`(wav)、`\x7fELF`、`flag{`。

## 二、编码链

按顺序尝试：hex → base64 → base32 → 二进制 → 反转 → rot13 → URL 编码 → 摩斯。
写脚本一次跑完，别手算。

## 三、PNG 调色板隐写（实测套路）

1. 解析 chunks：`IHDR PLTE tEXt IDAT IEND`，注意 IEND 之后可能追加 ZIP：
   ```python
   off = d.find(b"PK\x03\x04")
   if off >= 0: open("inner.zip","wb").write(d[off:])
   ```
2. **图像只用前 N 个颜色时，未使用的调色板项就是数据区**：
   ```python
   from PIL import Image
   pal = Image.open(p).getpalette()
   used = set(np.array(Image.open(p)).flatten())
   start = max(used)+1
   r = bytes(pal[3*i] for i in range(start, 256))
   print(r[:r.find(b"}")+1])   # R 通道常常就是明文
   ```
3. 也试所有通道的 bit plane（bit0..7），两种位序、两种字节序。

## 四、BMP / 像素隐写

- 24 位 BMP：按通道 + bit 位读，**注意 BMP 行是自底向上存储**。
- 常见：“蓝色通道 bit1，8 位一字节，左上到右下”。若读出来 flag 被截断，改**自底向上**再读一次。
- 代码模板：
  ```python
  im = Image.open(p).convert("RGB"); w,h = im.size; px = im.load()
  bits = [(px[x,y][2] >> 1) & 1 for y in range(h-1,-1,-1) for x in range(w)]
  ```

## 五、压缩包

- `zipfile` 看 `flag_bits & 1` 是否加密；密码常来自题面/tEXt/文件名。
- 伪加密：改中央目录的加密标志位。
- 嵌套包：递归解，注意文件名本身可能是数据（`session-<n>-<hex>`）。

## 六、二维码 / 图片

```python
import cv2, numpy as np
img = cv2.imdecode(np.fromfile(p, dtype=np.uint8), cv2.IMREAD_COLOR)
det = cv2.QRCodeDetector()
data, pts, _ = det.detectAndDecode(img)
```

中文路径必须用 `np.fromfile + cv2.imdecode`，`cv2.imread` 会失败。
低对比度：灰度 → 放大 2~8 倍（NEAREST）→ Otsu 二值/反色再解。

## 七、音频 / 流量 / 取证

- 音频：Audacity 频谱、DTMF、摩斯、LSB。
- 流量：`tshark -r x.pcap -Y http`，找上传/下载/flag。
- 内存：`volatility`（如可用），先 `imageinfo`。

## 输出

`FLAG: flag{...}` + 来源文件/偏移/解码链 + 复现命令。
