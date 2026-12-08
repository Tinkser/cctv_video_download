# CCTV 视频下载

下载 CCTV 视频并处理 H5E 加密，输出 MP4；也支持本地 TS 文件和分片目录。

## 安装依赖

需要 Python 3.10+ 和 FFmpeg，请确保 `ffmpeg` 已加入系统 `PATH`。

```bash
python -m pip install tqdm
ffmpeg -version
```

## 使用

在 `script.py` 所在目录执行，将示例地址或文件路径替换为实际输入。

下载 CCTV 视频页面或 M3U8 链接：

```bash
python script.py "视频页面或 M3U8 地址" -o video.mp4
```

转换本地 TS 文件：

```bash
python script.py input.ts -o video.mp4
```

合并本地 TS 分片目录（按文件名中的数字自然排序）：

```bash
python script.py ./segments -o video.mp4
```

设置下载与解密并发数（默认 `4`，范围 `1–32`）：

```bash
python script.py "视频页面或 M3U8 地址" -o video.mp4 --workers 8
```

查看帮助：

```bash
python script.py --help
```

省略 `-o` 时输出为 `out.mp4`，已有同名文件会被替换。仅支持完整点播列表，不支持直播、AES-128 HLS 加密或所有类型的 M3U8。
