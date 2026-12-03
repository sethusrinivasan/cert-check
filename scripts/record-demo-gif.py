#!/usr/bin/env python3
"""Record a real PTY terminal session running `cert-check` and render `docs/demo.gif`.

Every line of output, progress bar, ANSI color, timing, and finding summary in
the resulting GIF is captured directly from a live pseudo-terminal running the
compiled `cert-check` binary (nothing is mocked or fabricated).
"""

from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

COLS = 112
ROWS = 30

# GitHub Dark palette
BG = (13, 17, 23)
TITLE_BG = (22, 27, 34)
BORDER = (48, 54, 61)
FG_DEFAULT = (230, 237, 243)
FG_DIM = (139, 148, 158)

ANSI_COLORS = {
    30: (110, 118, 129),
    31: (255, 123, 114),  # red
    32: (63, 185, 80),    # green
    33: (210, 153, 34),   # yellow
    34: (88, 166, 255),   # blue
    35: (188, 140, 255),  # magenta
    36: (57, 197, 207),   # cyan
    37: (230, 237, 243),  # white
    90: (139, 148, 158),
    91: (255, 161, 152),
    92: (86, 211, 100),
    93: (227, 179, 65),
    94: (121, 192, 255),
    95: (210, 168, 255),
    96: (118, 227, 234),
    97: (255, 255, 255),
}


@dataclass
class Cell:
    ch: str = " "
    fg: tuple[int, int, int] = FG_DEFAULT
    bold: bool = False
    dim: bool = False


class TerminalGrid:
    """Minimal VT100/ANSI terminal grid handling real PTY control sequences."""

    CSI_RE = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])")

    def __init__(self, cols: int, rows: int) -> None:
        self.cols = cols
        self.rows = rows
        self.grid: list[list[Cell]] = [[Cell() for _ in range(cols)] for _ in range(rows)]
        self.cx = 0
        self.cy = 0
        self.fg = FG_DEFAULT
        self.bold = False
        self.dim = False
        self._buf = ""

    def _newline(self) -> None:
        self.cx = 0
        if self.cy + 1 < self.rows:
            self.cy += 1
        else:
            self.grid.pop(0)
            self.grid.append([Cell() for _ in range(self.cols)])

    def _apply_sgr(self, params: str) -> None:
        if not params:
            self.fg = FG_DEFAULT
            self.bold = False
            self.dim = False
            return
        for raw in params.split(";"):
            try:
                code = int(raw or "0")
            except ValueError:
                continue
            if code == 0:
                self.fg = FG_DEFAULT
                self.bold = False
                self.dim = False
            elif code == 1:
                self.bold = True
                self.dim = False
            elif code == 2:
                self.dim = True
                self.bold = False
            elif code == 22:
                self.bold = False
                self.dim = False
            elif code == 39:
                self.fg = FG_DEFAULT
            elif code in ANSI_COLORS:
                self.fg = ANSI_COLORS[code]

    def _apply_csi(self, params: str, final: str) -> None:
        if final == "m":
            self._apply_sgr(params)
        elif final == "K":
            mode = int(params or "0") if params.isdigit() else 0
            if mode == 0:
                for x in range(self.cx, self.cols):
                    self.grid[self.cy][x] = Cell()
            elif mode == 2:
                self.grid[self.cy] = [Cell() for _ in range(self.cols)]
        elif final == "J":
            mode = int(params or "0") if params.isdigit() else 0
            if mode == 2:
                self.grid = [[Cell() for _ in range(self.cols)] for _ in range(self.rows)]
                self.cx = 0
                self.cy = 0
        elif final == "H":
            parts = params.split(";") if params else []
            r = int(parts[0]) - 1 if len(parts) >= 1 and parts[0].isdigit() else 0
            c = int(parts[1]) - 1 if len(parts) >= 2 and parts[1].isdigit() else 0
            self.cy = max(0, min(self.rows - 1, r))
            self.cx = max(0, min(self.cols - 1, c))
        elif final == "G":
            c = (int(params) - 1) if params.isdigit() else 0
            self.cx = max(0, min(self.cols - 1, c))

    def feed(self, text: str) -> None:
        self._buf += text
        i = 0
        n = len(self._buf)
        while i < n:
            ch = self._buf[i]
            if ch == "\x1b":
                if i + 1 >= n:
                    break  # incomplete escape
                nxt = self._buf[i + 1]
                if nxt == "[":
                    m = self.CSI_RE.match(self._buf, i)
                    if not m:
                        if n - i < 24:
                            break  # wait for rest of CSI
                        i += 2
                        continue
                    self._apply_csi(m.group(1), m.group(2))
                    i = m.end()
                    continue
                i += 2
                continue
            if ch == "\r":
                self.cx = 0
            elif ch == "\n":
                self._newline()
            elif ch == "\b":
                self.cx = max(0, self.cx - 1)
            elif ch == "\t":
                self.cx = min(self.cols - 1, (self.cx + 8) & ~7)
            elif ord(ch) >= 32:
                if self.cx >= self.cols:
                    self._newline()
                fg = FG_DIM if self.dim and self.fg == FG_DEFAULT else self.fg
                if self.dim and self.fg != FG_DEFAULT:
                    fg = tuple(max(40, int(c * 0.65)) for c in self.fg)
                self.grid[self.cy][self.cx] = Cell(ch=ch, fg=fg, bold=self.bold, dim=self.dim)
                self.cx += 1
            i += 1
        self._buf = self._buf[i:]

    def snapshot(self) -> tuple[tuple[tuple[str, tuple[int, int, int], bool], ...], ...]:
        return tuple(tuple((c.ch, c.fg, c.bold) for c in row) for row in self.grid)


def run_pty_command(grid: TerminalGrid, cmd: str, env: dict[str, str], frames: list[tuple[float, object]]) -> int:
    """Type a real prompt + command into a real PTY and record live screen updates."""
    prompt = "\x1b[32;1m$\x1b[0m "
    grid.feed(prompt)
    frames.append((time.monotonic(), grid.snapshot()))

    # Show command typed cleanly (snapshot every 4 chars for crisp, compact GIF size), then run exact command in real PTY.
    for idx, ch in enumerate(cmd):
        grid.feed(ch)
        if idx % 4 == 3 or idx == len(cmd) - 1:
            frames.append((time.monotonic(), grid.snapshot()))
        time.sleep(0.008)
    grid.feed("\r\n")
    frames.append((time.monotonic(), grid.snapshot()))

    master_fd, slave_fd = pty.openpty()
    winsize = struct.pack("HHHH", ROWS, COLS, 0, 0)
    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)

    proc = subprocess.Popen(
        ["/bin/sh", "-c", cmd],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        close_fds=True,
    )
    os.close(slave_fd)

    while True:
        rlist, _, _ = select.select([master_fd], [], [], 0.03)
        if rlist:
            try:
                data = os.read(master_fd, 4096)
            except OSError:
                data = b""
            if not data:
                break
            grid.feed(data.decode("utf-8", errors="replace"))
            frames.append((time.monotonic(), grid.snapshot()))
        elif proc.poll() is not None:
            # Drain any buffered bytes
            while True:
                r2, _, _ = select.select([master_fd], [], [], 0.01)
                if not r2:
                    break
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                grid.feed(data.decode("utf-8", errors="replace"))
                frames.append((time.monotonic(), grid.snapshot()))
            break

    os.close(master_fd)
    return proc.wait()


def render_grid_image(snap, font_reg: ImageFont.FreeTypeFont, font_bold: ImageFont.FreeTypeFont) -> Image.Image:
    pad_x = 18
    pad_y = 14
    title_h = 34
    char_w = 8
    line_h = 18
    img_w = pad_x * 2 + COLS * char_w
    img_h = title_h + pad_y * 2 + ROWS * line_h

    img = Image.new("RGB", (img_w, img_h), BG)
    draw = ImageDraw.Draw(img)

    # Outer border & title bar
    draw.rectangle([0, 0, img_w - 1, title_h], fill=TITLE_BG)
    draw.line([0, title_h, img_w, title_h], fill=BORDER, width=1)
    draw.rectangle([0, 0, img_w - 1, img_h - 1], outline=BORDER, width=1)

    for idx, clr in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        cx = 18 + idx * 20
        cy = title_h // 2
        draw.ellipse([cx - 5, cy - 5, cx + 5, cy + 5], fill=clr)
    draw.text((86, 9), "cert-check — live PTY capture (112x30)", font=font_reg, fill=FG_DIM)

    for r_idx, row in enumerate(snap):
        y = title_h + pad_y + r_idx * line_h
        for c_idx, (ch, fg, bold) in enumerate(row):
            if ch == " ":
                continue
            x = pad_x + c_idx * char_w
            draw.text((x, y), ch, font=font_bold if bold else font_reg, fill=fg)

    return img


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    os.chdir(repo_root)

    bin_path = repo_root / "target/release/cert-check"
    if not bin_path.is_file():
        subprocess.run(["cargo", "build", "--release", "--quiet"], check=True)

    font_reg = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13)
    font_bold = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 13)

    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env["CLICOLOR_FORCE"] = "1"
    env.pop("NO_COLOR", None)
    env["PATH"] = f"{bin_path.parent}:{env.get('PATH', '')}"

    badssl_db = "/tmp/cert-check-gif-badssl.sqlite"
    rds_db = "/tmp/cert-check-gif-rds.sqlite"
    for p in (badssl_db, rds_db):
        if os.path.exists(p):
            os.remove(p)

    grid = TerminalGrid(COLS, ROWS)
    raw_frames: list[tuple[float, object]] = []

    commands = [
        f"cert-check --db {badssl_db} ingest samples/badssl/normalized.pem --source-kind badssl",
        (
            f"cert-check --db {badssl_db} scan --allow-revocation-unknown "
            "--blocklist policies/distrusted-cas.txt "
            "--lua-check checks/tls-baseline-2026.lua "
            "--exhaustive-ec-sweep --exhaustive-ec-max-scalar 4096"
        ),
        f"cert-check --db {rds_db} ingest samples/rds-global-bundle.pem --source-kind aws-rds",
        (
            f"cert-check --db {rds_db} scan --allow-revocation-unknown "
            "--blocklist policies/distrusted-cas.txt "
            "--lua-check checks/pqc-nsa-advisory.lua"
        ),
        f"cert-check --db {rds_db} report --format html --output /tmp/rds-pqc.html",
    ]

    for cmd in commands:
        rc = run_pty_command(grid, cmd, env, raw_frames)
        if rc != 0:
            raise SystemExit(f"command failed ({rc}): {cmd}")
        time.sleep(0.55)
        raw_frames.append((time.monotonic(), grid.snapshot()))

    # Hold final screen briefly at end of loop
    time.sleep(1.5)
    raw_frames.append((time.monotonic(), grid.snapshot()))

    # Deduplicate identical snapshots while preserving elapsed delays
    dedup_images: list[Image.Image] = []
    durations_ms: list[int] = []
    prev_snap = None
    last_t = raw_frames[0][0]
    for idx, (ts, snap) in enumerate(raw_frames):
        if snap == prev_snap and idx < len(raw_frames) - 1:
            continue
        if dedup_images:
            dt_ms = max(45, min(1800, int((ts - last_t) * 1000)))
            durations_ms.append(dt_ms)
        dedup_images.append(render_grid_image(snap, font_reg, font_bold))
        prev_snap = snap
        last_t = ts
    durations_ms.append(2600)

    out_gif = repo_root / "docs/demo.gif"
    sample_idxs = sorted({0, len(dedup_images) // 3, (2 * len(dedup_images)) // 3, len(dedup_images) - 1})
    sample_strip = Image.new("RGB", (dedup_images[0].width, dedup_images[0].height * len(sample_idxs)))
    for k, s_idx in enumerate(sample_idxs):
        sample_strip.paste(dedup_images[s_idx], (0, k * dedup_images[0].height))
    palette_img = sample_strip.convert("P", palette=Image.Palette.ADAPTIVE, colors=64)
    quantized = [im.quantize(palette=palette_img, dither=Image.Dither.NONE) for im in dedup_images]
    quantized[0].save(
        out_gif,
        save_all=True,
        append_images=quantized[1:],
        duration=durations_ms,
        loop=0,
        optimize=True,
    )
    print(f"Captured {len(quantized)} real PTY frames -> {out_gif} ({out_gif.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
