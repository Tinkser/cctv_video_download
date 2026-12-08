# SPDX-License-Identifier: GPL-3.0-only
"""Download CCTV H5E videos and decrypt/remux them to MP4 using Python."""
from __future__ import annotations

import argparse
from contextlib import nullcontext
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass
import html
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import Request, urlopen

try:
    from tqdm import tqdm
except ImportError:
    tqdm = None


_MASK32 = 0xFFFFFFFF
_F5_BASE = (160, 192, 224, 256, 288, 320)
_TAIL_GUARD = 17


class Progress:
    def __init__(self, download_total: int, decrypt_total: int) -> None:
        self.download_total = download_total
        self.decrypt_total = decrypt_total
        self.download_done = 0
        self.decrypt_done = 0
        if tqdm is None:
            raise ValueError('缺少 tqdm 进度条库，请运行：python -m pip install tqdm')
        total = download_total + decrypt_total
        description = (f'DOWNLOADED 0/{download_total} DECRYPTED 0/{decrypt_total}'
                       if download_total else f'DECRYPTED 0/{decrypt_total}')
        self.bar = tqdm(total=total, desc=description, ascii=True, unit='segment',
                        dynamic_ncols=True, file=sys.stdout,
                        bar_format='{desc} [{bar:24}] {percentage:3.0f}%')

    def _update(self, stage: str, done: int, total: int) -> None:
        self.bar.set_description_str(f'{stage} {done}/{total}', refresh=False)
        self.bar.update(1)

    def downloaded(self, done: int) -> None:
        self.download_done = done
        self._update('DOWNLOADED', done, self.download_total)

    def decrypted(self, done: int) -> None:
        self.decrypt_done = done
        self._update('DECRYPTED', done, self.decrypt_total)

    def close(self) -> None:
        self.bar.close()


def _rbsp_offsets(nal: bytes | bytearray) -> list[int]:
    offsets: list[int] = []
    i = 0
    while i < len(nal):
        if i + 2 < len(nal) and nal[i : i + 3] == b"\x00\x00\x03":
            offsets.extend((i, i + 1))
            i += 3
        else:
            offsets.append(i)
            i += 1
    return offsets


def _drop_epbs(nal: bytearray, positions: list[int]) -> None:
    for pos in reversed(positions):
        if pos + 2 < len(nal):
            del nal[pos + 2]


def tea_decrypt_block(block: bytes, key: bytes) -> bytes:
    """Decrypt one 8-byte block with the worker's 16-round little-endian TEA."""
    if len(block) != 8 or len(key) != 16:
        raise ValueError("TEA-16 requires an 8-byte block and 16-byte key")
    v0 = int.from_bytes(block[:4], "little")
    v1 = int.from_bytes(block[4:], "little")
    k0, k1, k2, k3 = (int.from_bytes(key[i : i + 4], "little") for i in range(0, 16, 4))
    delta = 0x9E3779B9
    total = (delta * 16) & _MASK32
    for _ in range(16):
        v1 = (v1 - ((((v0 << 4) + k2) ^ (v0 + total) ^ ((v0 >> 5) + k3)))) & _MASK32
        v0 = (v0 - ((((v1 << 4) + k0) ^ (v1 + total) ^ ((v1 >> 5) + k1)))) & _MASK32
        total = (total - delta) & _MASK32
    return v0.to_bytes(4, "little") + v1.to_bytes(4, "little")


def _stride_f5(key_head: bytes) -> int:
    if len(key_head) < 6:
        return 0
    little_word = int.from_bytes(key_head[:4], "little")
    index = little_word % 6
    return _F5_BASE[index] | key_head[index]


def decrypt_type5_nal(nal: bytes | bytearray) -> bytes:
    """Decrypt one H.264 IDR NAL (header included), preserving short NALs."""
    out = bytearray(nal)
    if len(out) < 21:
        return bytes(out)

    rbsp = _rbsp_offsets(out)
    if len(rbsp) < 21:
        return bytes(out)
    key = bytes(out[rbsp[5 + i]] for i in range(16))
    stride = _stride_f5(key[:6])
    if stride < 8:
        return bytes(out)

    epbs = [i for i in range(len(out) - 2) if out[i : i + 3] == b"\x00\x00\x03"]
    changed = False
    k = 0
    while True:
        offset = 64 + k * stride
        if offset + _TAIL_GUARD > len(rbsp) or offset + 8 > len(rbsp):
            break
        positions = rbsp[offset : offset + 8]
        block = bytes(out[pos] for pos in positions)
        plain = tea_decrypt_block(block, key)
        for pos, value in zip(positions, plain):
            out[pos] = value
        changed = True
        k += 1

    if changed and epbs:
        for pos in reversed(epbs):
            if pos + 2 < len(out):
                del out[pos + 2]
    return bytes(out)


def _type1_fbit(word: int) -> int:
    w0 = (word >> 0) & 1
    w8 = (word >> 8) & 1
    w15 = (word >> 15) & 1
    w19 = (word >> 19) & 1
    w25 = (word >> 25) & 1
    w30 = (word >> 30) & 1
    w31 = (word >> 31) & 1
    t = w0 | w8
    return (
        w31
        ^ w15
        ^ t
        ^ (w8 & w19)
        ^ (w25 & (w0 ^ w19))
        ^ (w0 & (1 ^ w8) & w30)
        ^ ((1 ^ w0) & w19 & w30)
        ^ (w25 & w30 & (w8 ^ w19))
    ) & 1


def _type1_flip_mask(header: bytes) -> int:
    if len(header) < 3:
        return 0
    b0, b1, b2 = header[:3]
    bits: list[int] = []
    if b0 == 0x01 and b1 == 0xA8:
        bits = [7 if b2 & 1 else -1, 6 if b2 & 2 else -1, 2 if not b2 & 0x20 else -1,
                4 if b2 & 0x08 else -1, 3 if b2 & 0x10 else -1,
                1 if b2 & 0x40 else -1, 0 if b2 & 0x80 else -1, 9, 12]
    elif b0 == 0x61:
        bits = [0 if b2 & 2 else -1, 1 if b2 & 1 else -1,
                2 if not b2 & 0x20 else -1, 4 if b2 & 0x08 else -1,
                5 if b2 & 0x04 else -1, 6 if b2 & 0x02 else -1,
                7 if b2 & 0x01 else -1, 14 if b2 & 0x08 else -1,
                15 if b2 & 0x04 else -1]
    elif (b0 & 0x1F) == 1 and (b1 & 0xF0) == 0x90:
        t = (b1 >> 2) & 1
        s2 = (b0 & 1) ^ ((b2 >> 5) & 1) if t else 1 ^ ((b2 >> 5) & 1)
        bits = [
            0 if b2 & 0x80 else -1, 1 if b2 & 0x40 else -1,
            2 if s2 else -1, 3 if b2 & 0x10 else -1,
            4 if b2 & 0x08 else -1, 5 if b2 & 0x04 else -1,
            6 if b2 & 0x02 else -1, 7 if b2 & 0x01 else -1,
            9 if (t and b0 & 1) or not t else -1,
            10 if (t and b0 & 1) or not t else -1,
            11 if (t and b0 & 1) or not t else -1,
            12 if (t and b0 & 1) or not t else -1,
            13 if t else -1, 14 if (t and b0 & 1) or not t else -1,
            15 if b1 & 1 else -1,
        ]
    elif b0 == 0x41 and b1 == 0x88:
        bits = [
            0 if b2 & 0x80 else -1, 1 if b2 & 0x40 else -1,
            2 if not b2 & 0x20 else -1, 3 if b2 & 0x10 else -1,
            4 if b2 & 0x08 else -1, 5 if b2 & 0x04 else -1,
            6 if b2 & 0x02 else -1, 7 if b2 & 0x01 else -1,
            9, 10, 12, 15 if b1 & 1 else -1,
        ]
    return sum(1 << bit for bit in bits if bit >= 0)


def _type1_g(x: int, y: int, flip_mask: int) -> int:
    word = (x & 0xFFFF) | ((y & 0xFFFF) << 16)
    result = 0
    for step in range(16):
        value = _type1_fbit(word) ^ ((flip_mask >> step) & 1)
        bit = value ^ (1 if step in (2, 8, 9, 10) else 0)
        result |= bit << (15 - step)
        word = ((word << 1) | bit) & _MASK32
    return result


def decrypt_type1_nal(nal: bytes | bytearray) -> bytes:
    """Decrypt one H.264 non-IDR NAL in new mode."""
    out = bytearray(nal)
    if len(out) < 129:
        return bytes(out)
    header = bytes(out[:3])
    rbsp = _rbsp_offsets(out)
    stride = _stride_f5(bytes(out[rbsp[i]] for i in range(1, min(7, len(rbsp)))))
    if not stride:
        stride = 511
    epbs = [i for i in range(len(out) - 2) if out[i : i + 3] == b"\x00\x00\x03"]
    flip = _type1_flip_mask(header)
    k = 0
    while True:
        offset = 64 + k * stride
        if offset + _TAIL_GUARD > len(rbsp) or offset + 4 > len(rbsp):
            break
        positions = rbsp[offset : offset + 4]
        block = bytes(out[pos] for pos in positions)
        x = int.from_bytes(block[:2], "little")
        y = int.from_bytes(block[2:], "little")
        p1 = _type1_g(x, y, flip)
        plain = p1.to_bytes(2, "little") + x.to_bytes(2, "little")
        for pos, value in zip(positions, plain):
            out[pos] = value
        k += 1
    if epbs:
        _drop_epbs(out, epbs)
    return bytes(out)


class H5ESession:
    """Tracks type-25 mode changes while decoding consecutive H.264 NALs."""

    def __init__(self) -> None:
        self.new_mode = False
        self.enabled = False

    def decrypt_nal(self, nal: bytes | bytearray) -> bytes:
        if not nal:
            return bytes(nal)
        ntype = nal[0] & 0x1F
        if ntype == 25:
            self.enabled = len(nal) >= 2 and nal[1] == 1
            if len(nal) >= 4 and nal[2] == 1:
                if nal[3] == 9:
                    self.new_mode = True
                elif nal[3] == 6:
                    self.new_mode = False
            return bytes(nal)
        if not self.enabled or ntype not in (1, 5):
            return bytes(nal)
        if not self.new_mode:
            return decrypt_classic_nal(nal)
        if ntype == 5:
            return decrypt_type5_nal(nal)
        return decrypt_type1_nal(nal)


_ANNEX_B = re.compile(b"\x00\x00(?:\x00)?\x01")


def _payload_start(packet: bytes) -> int:
    control = (packet[3] >> 4) & 3
    if control in (0, 2):
        return 188
    return 4 if control == 1 else 5 + packet[4]


def main() -> None:
    parser = argparse.ArgumentParser(description="Download the highest-resolution CCTV video and decrypt directly to MP4")
    parser.add_argument("input", help="CCTV webpage URL, HLS URL, local TS file or directory")
    parser.add_argument("-o", "--output", type=Path, help="Output MP4 path (default: out.mp4)")
    parser.add_argument("--workers", type=int, default=4,
                        help="Concurrent downloads and parallel video decryption (default: 4)")
    args = parser.parse_args()
    args.output = args.output or Path('out.mp4')
    if args.workers < 1 or args.workers > 32:
        parser.error('--workers must be between 1 and 32')
    if args.input.lower().startswith(('http://', 'https://')):
        if args.output.suffix.lower() != '.mp4':
            parser.error('URL downloads require an .mp4 output')
        download_to_mp4(args.input, args.output, workers=args.workers)
    elif args.output.suffix.lower() == '.mp4':
        args.input = Path(args.input)
        inputs = (sorted(args.input.glob('*.ts'),
                         key=lambda p: [int(s) if s.isdigit() else s.lower()
                                        for s in re.split(r'(\d+)', p.name)])
                  if args.input.is_dir() else [args.input])
        to_mp4(inputs, args.output, workers=args.workers,
               progress=Progress(0, len(inputs)))
    else:
        parser.error('Output must use the .mp4 extension')
    print(f"Wrote {args.output} ({args.output.stat().st_size} bytes)")


def decrypt_classic_nal(nal: bytes | bytearray) -> bytes:
    out = bytearray(nal)
    if len(out) < 129:
        return bytes(out)
    rbsp = _rbsp_offsets(out)
    if len(rbsp) < 129:
        return bytes(out)
    key = bytes(out[rbsp[16 + i]] for i in range(16))
    epbs = [i for i in range(len(out) - 2) if out[i : i + 3] == b"\x00\x00\x03"]
    changed = False
    k = 0
    while True:
        offset = 32 + k * 80
        if offset + 80 > len(rbsp):
            break
        positions = rbsp[offset : offset + 8]
        block = bytes(out[pos] for pos in positions)
        plain = tea_decrypt_block(block, key)
        for pos, value in zip(positions, plain):
            out[pos] = value
        changed = True
        k += 1
    if changed and epbs:
        _drop_epbs(out, epbs)
    return bytes(out)


@dataclass(frozen=True)
class Playlist:
    url: str
    text: str
    width: int = 0
    height: int = 0
    bandwidth: int = 0

    @property
    def quality(self):
        return self.width * self.height, self.bandwidth


def fetch(url: str, referer: str, attempts: int = 3) -> tuple[bytes, str]:
    for attempt in range(attempts):
        try:
            request = Request(url, headers={'User-Agent': 'Mozilla/5.0', 'Referer': referer})
            with urlopen(request, timeout=40) as response:
                data = response.read()
                expected = response.headers.get('Content-Length')
                if expected and len(data) != int(expected):
                    raise OSError(f'Incomplete HTTP response: {url}')
                return data, response.geturl()
        except (OSError, HTTPError, URLError, HTTPException) as exc:
            if attempt + 1 == attempts:
                raise ValueError(f'Download failed: {url}: {exc}') from exc
            time.sleep(attempt + 1)
    raise AssertionError('unreachable')


def extract_pid(page: str) -> str:
    for pattern in (
        r'(?:["\']?(?:guid|videoCenterId|video_id|videoId|pid)["\']?)\s*[:=]\s*["\']([a-f0-9]{32})["\']',
        r'videoCenterId=([a-f0-9]{32})',
    ):
        match = re.search(pattern, html.unescape(page), re.I)
        if match:
            return match[1]
    raise ValueError('No CCTV video ID found in this webpage')


def without_bitrate_cap(url: str) -> str:
    parts = urlsplit(url)
    query = [(key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True)
             if key.lower() != 'maxbr']
    return urlunsplit(parts._replace(query=urlencode(query)))


def variants(text: str, base: str) -> list[Playlist]:
    result = []
    attributes = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith('#EXT-X-STREAM-INF:'):
            attributes = dict(re.findall(r'([A-Z0-9-]+)=("[^"]*"|[^,]*)', line.split(':', 1)[1]))
        elif line and not line.startswith('#') and attributes is not None:
            resolution = attributes.get('RESOLUTION', '0x0').lower().split('x')
            width, height = map(int, resolution)
            result.append(Playlist(urljoin(base, line), '', width, height,
                                   int(attributes.get('BANDWIDTH', 0))))
            attributes = None
    return result


def load_best(url: str, referer: str, depth: int = 0) -> Playlist:
    if depth > 5:
        raise ValueError('HLS master playlist nesting exceeds limit')
    data, resolved = fetch(url, referer)
    text = data.decode('utf-8-sig').strip()
    if not text.startswith('#EXTM3U'):
        raise ValueError(f'Not an HLS playlist: {resolved}')
    choices = variants(text, resolved)
    if not choices:
        return Playlist(resolved, text)
    selected = max(choices, key=lambda item: item.quality)
    media = load_best(selected.url, referer, depth + 1)
    return Playlist(media.url, media.text, selected.width, selected.height, selected.bandwidth)


def resolve_page(url: str) -> Playlist:
    if urlsplit(url).path.lower().endswith('.m3u8'):
        return load_best(without_bitrate_cap(url), url)
    host = (urlsplit(url).hostname or '').lower()
    if not (host == 'cctv.cn' or host.endswith('.cctv.cn')
            or host == 'cctv.com' or host.endswith('.cctv.com')):
        raise ValueError('Expected a CCTV webpage URL or an HLS .m3u8 URL')
    raw, page_url = fetch(url, url)
    pid = extract_pid(raw.decode('utf-8', errors='replace'))
    raw, _ = fetch('https://vdn.apps.cntv.cn/api/getHttpVideoInfo.do?' + urlencode({'pid': pid}), page_url)
    metadata = json.loads(raw)
    manifest = metadata.get('manifest') or {}
    urls = [manifest.get('hls_h5e_url'), metadata.get('hls_url')]
    playlists = []
    errors = []
    for candidate in dict.fromkeys(filter(None, urls)):
        try:
            playlists.append(load_best(without_bitrate_cap(candidate), page_url))
        except ValueError as exc:
            errors.append(str(exc))
    if not playlists:
        raise ValueError('No available HLS stream: ' + '; '.join(errors))
    return max(playlists, key=lambda item: item.quality)


def segment_urls(playlist: Playlist) -> list[str]:
    if '#EXT-X-ENDLIST' not in playlist.text:
        raise ValueError('Only complete VOD playlists are supported')
    for raw in playlist.text.splitlines():
        line = raw.strip()
        if line.startswith('#EXT-X-KEY:') and not re.search(r'(?:^|,)METHOD=NONE(?:,|$)', line.split(':', 1)[1]):
            raise ValueError('This playlist uses HLS key encryption; only clear TS/H5E NAL streams are supported')
        if line.startswith(('#EXT-X-MAP:', '#EXT-X-BYTERANGE:', '#EXT-X-DISCONTINUITY')):
            raise ValueError(f'Unsupported HLS layout: {line.split(":", 1)[0]}')
    urls = [urljoin(playlist.url, line.strip()) for line in playlist.text.splitlines()
            if line.strip() and not line.lstrip().startswith('#')]
    if not urls:
        raise ValueError('HLS playlist has no media segments')
    return urls


def download_to_mp4(url: str, output: Path, *, workers: int = 4) -> None:
    if not shutil.which('ffmpeg'):
        raise ValueError('未检测到 FFmpeg。请安装 FFmpeg，将包含 ffmpeg.exe 的 bin 目录添加到系统 PATH，然后重启终端；可运行 ffmpeg -version 检查。')
    playlist = resolve_page(url)
    urls = segment_urls(playlist)
    print(f'QUALITY {playlist.width}x{playlist.height} {playlist.bandwidth} bps; {len(urls)} segments', flush=True)
    progress = Progress(len(urls), len(urls))
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='h5e-download-', dir=output.parent) as folder:
        def download(item):
            index, segment_url = item
            data, _ = fetch(segment_url, url)
            if not data or len(data) % 188 or data[0] != 0x47:
                raise ValueError(f'Segment {index} is not a complete MPEG-TS file')
            path = Path(folder) / f'{index}.ts'
            path.write_bytes(data)
            return path
        inputs = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for index, path in enumerate(pool.map(download, enumerate(urls)), 1):
                inputs.append(path)
                progress.downloaded(index)
        to_mp4(inputs, output, workers=workers, progress=progress)


def decrypt_pes(pes: bytes, session: H5ESession) -> bytes:
    if len(pes) < 9 or pes[:3] != b'\x00\x00\x01':
        raise ValueError('Invalid video PES header')
    head = 9 + pes[8]
    if head > len(pes):
        raise ValueError('Truncated video PES header')
    es = pes[head:]
    starts = list(_ANNEX_B.finditer(es))
    nals = []
    for index, match in enumerate(starts):
        end = starts[index + 1].start() if index + 1 < len(starts) else len(es)
        nal = es[match.end():end]
        if not nal:
            continue
        plain = session.decrypt_nal(nal)
        if nal[0] & 31 == 25:
            continue
        # H5E removes its OUTER prevention layer; the result already contains
        # the standard H.264 EBSP layer. Escaping it again corrupts short slices.
        nals.append(plain)
    # Some encoders put buffering-period SEI before its SPS. Put parameter
    # sets first so decoders can resolve that reference on the first frame.
    params = [n for n in nals if n[0] & 31 in (7, 8)]
    if params:
        aud = [n for n in nals if n[0] & 31 == 9]
        nals = aud + params + [n for n in nals if n[0] & 31 not in (7, 8, 9)]
    payload = b''.join(b'\x00\x00\x00\x01' + n for n in nals)
    header = bytearray(pes[:head])
    # Unbounded length is permitted for video PES and accommodates size changes.
    header[4:6] = b'\x00\x00'
    return bytes(header) + payload


def _packetize(pes: bytes, pid: int, counter: int, adaptation: bytes):
    offset = 0
    first = True
    while offset < len(pes):
        field = adaptation if first else b''
        capacity = 184 - (len(field) + 1 if field else 0)
        size = min(capacity, len(pes) - offset)
        extra = capacity - size
        has_adaptation = bool(field) or extra > 0
        header = bytes((0x47, (0x40 if first else 0) | (pid >> 8),
                        pid & 255, (0x30 if has_adaptation else 0x10) | counter))
        if has_adaptation:
            length = 183 - size
            if not field and length:
                field = b'\x00'
            header += bytes((length,)) + field + b'\xff' * (length - len(field))
        yield header + pes[offset:offset + size]
        counter = (counter + 1) & 15
        offset += size
        first = False


def _decrypt_pes_worker(job: tuple[bytes, bool, bool]) -> bytes:
    pes, enabled, new_mode = job
    session = H5ESession()
    session.enabled = enabled
    session.new_mode = new_mode
    return decrypt_pes(pes, session)


def _advance_session(pes: bytes, session: H5ESession) -> None:
    if len(pes) < 9:
        return
    es = pes[9 + pes[8]:]
    starts = list(_ANNEX_B.finditer(es))
    for index, match in enumerate(starts):
        end = starts[index + 1].start() if index + 1 < len(starts) else len(es)
        nal = es[match.end():end]
        if nal and nal[0] & 31 == 25:
            session.decrypt_nal(nal)


def decrypt_ts(data: bytes, session: H5ESession | None = None,
               video_pid: int = 0x100, executor=None, workers: int = 1) -> bytes:
    """Rebuild video PES; retain timestamps, PCR, tables and AAC packets."""
    if not data or len(data) % 188:
        raise ValueError('Input must contain complete 188-byte MPEG-TS packets')
    session = session if session is not None else H5ESession()
    events = []
    pes = bytearray()
    pending = []
    adaptation = b''

    def flush():
        if pes:
            events.append(('video', bytes(pes), adaptation, pending.copy()))
            pes.clear()
        pending.clear()

    for offset in range(0, len(data), 188):
        packet = data[offset:offset + 188]
        if packet[0] != 0x47:
            raise ValueError(f'Invalid TS sync byte at {offset}')
        pid = ((packet[1] & 31) << 8) | packet[2]
        if pid != video_pid:
            if pes:
                pending.append(packet)
            else:
                events.append(('packet', packet))
            continue
        start = _payload_start(packet)
        if start >= 188:
            continue
        if packet[1] & 0x40:
            flush()
            adaptation = packet[5:5 + packet[4]] if ((packet[3] >> 4) & 2 and packet[4]) else b''
            if packet[start:start + 3] != b'\x00\x00\x01':
                raise ValueError('Video payload does not start with PES')
        if pes or packet[1] & 0x40:
            pes.extend(packet[start:])
    flush()
    jobs = []
    for event in events:
        if event[0] == 'video':
            raw_pes = event[1]
            jobs.append((raw_pes, session.enabled, session.new_mode))
            _advance_session(raw_pes, session)
    if not jobs:
        raise ValueError(f'No video PES found on PID {video_pid:#x}')
    if executor is not None and workers > 1 and len(jobs) > 1:
        chunk_size = max(1, len(jobs) // (workers * 4))
        decoded = list(executor.map(_decrypt_pes_worker, jobs, chunksize=chunk_size))
    else:
        decoded = [_decrypt_pes_worker(job) for job in jobs]
    out = bytearray()
    counter = 0
    video_index = 0
    for event in events:
        if event[0] == 'packet':
            out.extend(event[1])
            continue
        _, _, first_adaptation, following_packets = event
        for packet in _packetize(decoded[video_index], video_pid, counter, first_adaptation):
            out.extend(packet)
            counter = (counter + 1) & 15
        out.extend(b''.join(following_packets))
        video_index += 1
    return bytes(out)


def to_mp4(inputs: list[Path], output: Path, video_pid: int = 0x100,
           workers: int = 1, progress: Progress | None = None) -> None:
    executable = shutil.which('ffmpeg')
    if not executable:
        raise ValueError('未检测到 FFmpeg。请安装 FFmpeg，将包含 ffmpeg.exe 的 bin 目录添加到系统 PATH，然后重启终端；可运行 ffmpeg -version 检查。')
    if not inputs:
        raise ValueError('No input TS files found')
    if output.resolve() in [p.resolve() for p in inputs]:
        raise ValueError('Output must not overwrite an input file')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='h5e-', dir=output.parent) as directory:
        temp = Path(directory)
        transport = temp / 'decrypted.ts'
        session = H5ESession()
        progress = progress or Progress(0, len(inputs))
        pool_context = ProcessPoolExecutor(max_workers=workers) if workers > 1 else nullcontext(None)
        with pool_context as pool, transport.open('wb') as target:
            for index, path in enumerate(inputs, 1):
                target.write(decrypt_ts(path.read_bytes(), session, video_pid, pool, workers))
                progress.decrypted(index)
        mp4 = temp / 'output.mp4'
        subprocess.run([executable, '-hide_banner', '-v', 'error', '-nostdin',
                        '-y', '-i', str(transport), '-map', '0:v:0',
                        '-map', '0:a?', '-c', 'copy', '-movflags', '+faststart',
                        str(mp4)], check=True)
        os.replace(mp4, output)
        progress.close()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        print('Cancelled.', file=sys.stderr)
        raise SystemExit(130) from None
