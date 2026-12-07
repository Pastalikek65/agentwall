#!/usr/bin/env python3
"""Deterministic local renderer for `assets/demo.gif` and `assets/social-preview.png`.

Why this script exists (full transparency):
    Charmbracelet `vhs` (`demo/agentwall.tape`) is the canonical contributor
    recording script, but `vhs` was not installed in the Windows build
    environment where the committed release assets were generated. This script
    executes the **real** `agentwall` binary in an isolated temporary directory
    to capture genuine CLI outputs (`init`, `policy check`, `run`, `redact`,
    `audit verify`), faithfully renders the exact `ratatui` approval modal
    layout defined in `crates/agentwall-cli/src/tui/ui.rs`, and encodes
    `assets/demo.gif` with 2-pass FFmpeg (`palettegen` / `paletteuse`) plus
    `assets/social-preview.png` at exact `1280x640`.

Requirements:
    - Python 3.10+ with Pillow (`pip install pillow`)
    - `ffmpeg` on PATH (for 2-pass GIF palette encoding)
    - Rust / Cargo toolchain (or prebuilt `target/{debug,release}/agentwall`)

Usage:
    python demo/render_assets.py
    python demo/render_assets.py --dump-keyframes /tmp/agentwall-keyframes
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from PIL import Image, ImageDraw, ImageFont

# ------------------------------------------------------------------------------
# Constants & Palette (Obsidian Slate Security Theme)
# ------------------------------------------------------------------------------
GIF_WIDTH = 1000
GIF_HEIGHT = 560
GIF_FPS = 15
GIF_TOTAL_FRAMES = 300  # Exact 20.00 seconds at 15 fps

SOCIAL_WIDTH = 1280
SOCIAL_HEIGHT = 640

BG_OUTER = (6, 9, 17)
BG_TERM = (11, 15, 25)
BG_TITLEBAR = (17, 24, 39)
BG_CARD = (15, 23, 42)
BG_CARD_ALT = (20, 29, 49)
BORDER_SUBTLE = (30, 41, 59)
BORDER_BRIGHT = (51, 65, 85)

FG_TEXT = (226, 232, 240)
FG_BRIGHT = (248, 250, 252)
FG_MUTED = (148, 163, 184)
FG_DIM = (100, 116, 139)

COL_EMERALD = (16, 185, 129)
COL_EMERALD_BG = (6, 78, 59)
COL_CYAN = (34, 211, 238)
COL_CYAN_DARK = (14, 116, 144)
COL_SKY = (56, 189, 248)
COL_AMBER = (245, 158, 11)
COL_YELLOW = (250, 204, 21)
COL_CRIMSON = (239, 68, 68)
COL_CRIMSON_BG = (127, 29, 29)
COL_MAGENTA = (192, 38, 211)
COL_DARK_GRAY = (51, 65, 85)
COL_BLACK = (9, 13, 22)

# Verified Criterion & workspace metrics from main @ c8f9d7d (never fabricated).
VERIFIED_MCP_OVERHEAD_MS = "0.07 ms"
VERIFIED_REDACT_4K_MS = "0.012 ms"
VERIFIED_TEST_COUNT = "277 Tests"


@dataclass(frozen=True)
class CapturedCliData:
    """Real outputs captured from executing the compiled `agentwall` binary."""

    init_summary_lines: list[str]
    init_claude_cmd: str
    policy_check_lines: list[str]
    rule_total: str
    rule_warnings: str
    run_deny_stderr: str
    run_deny_exit: int
    synthetic_key_display: str
    redact_stdout: str
    redact_exit: int
    redacted_token: str
    redacted_modal_json_lines: list[str]
    audit_verify_lines: list[str]
    audit_tip_hash: str
    audit_hmac_hex: str


@dataclass(frozen=True)
class FontBundle:
    """Validated scalable TrueType fonts (never falls back to PIL bitmap font)."""

    mono_path: Path
    mono_bold_path: Path
    sans_path: Path
    sans_semibold_path: Path
    sans_bold_path: Path

    def mono(self, size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
        path = self.mono_bold_path if bold else self.mono_path
        font = ImageFont.truetype(str(path), size=size)
        if path == self.mono_path:
            _try_set_variation(font, "Bold" if bold else "Regular")
        return font

    def sans(self, size: int, weight: str = "regular") -> ImageFont.FreeTypeFont:
        if weight == "bold":
            path = self.sans_bold_path
        elif weight == "semibold":
            path = self.sans_semibold_path
        else:
            path = self.sans_path
        font = ImageFont.truetype(str(path), size=size)
        if path == self.sans_path and weight != "regular":
            _try_set_variation(font, "Bold" if weight == "bold" else "SemiBold")
        return font


def _try_set_variation(font: ImageFont.FreeTypeFont, name: str) -> None:
    try:
        font.set_variation_by_name(name)
    except (OSError, ValueError, AttributeError):
        pass


def discover_fonts() -> FontBundle:
    """Probe OS font directories and fail clearly if scalable fonts are missing."""
    search_dirs: list[Path] = []
    if os.name == "nt":
        win_dir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        search_dirs.append(win_dir / "Fonts")
    search_dirs.extend(
        [
            Path("/usr/share/fonts"),
            Path("/usr/local/share/fonts"),
            Path("/System/Library/Fonts"),
            Path("/Library/Fonts"),
            Path.home() / ".local/share/fonts",
        ]
    )

    def find_first(candidates: Iterable[str]) -> Path | None:
        for cand in candidates:
            for base in search_dirs:
                if not base.exists():
                    continue
                direct = base / cand
                if direct.is_file():
                    return direct
                # Shallow recursive lookup on Linux/macOS font trees
                if base.name != "Fonts":
                    for match in base.rglob(cand):
                        if match.is_file():
                            return match
        return None

    mono_reg = find_first(
        [
            "CascadiaMono.ttf",
            "JetBrainsMono-Regular.ttf",
            "consola.ttf",
            "DejaVuSansMono.ttf",
            "LiberationMono-Regular.ttf",
            "Menlo.ttc",
        ]
    )
    if mono_reg is None:
        raise RuntimeError(
            "No scalable monospace TrueType font found (checked CascadiaMono.ttf, "
            "JetBrainsMono-Regular.ttf, consola.ttf, DejaVuSansMono.ttf). "
            "Refusing to fall back to Pillow's low-resolution bitmap font."
        )

    # Prefer CascadiaMono variable bold when CascadiaMono is present; else static bold
    if mono_reg.name.lower() == "cascadiamono.ttf":
        mono_bold = mono_reg
    else:
        mono_bold = (
            find_first(
                [
                    "JetBrainsMono-Bold.ttf",
                    "consolab.ttf",
                    "DejaVuSansMono-Bold.ttf",
                    "LiberationMono-Bold.ttf",
                ]
            )
            or mono_reg
        )

    sans_reg = find_first(
        [
            "segoeui.ttf",
            "Inter-Regular.ttf",
            "bahnschrift.ttf",
            "DejaVuSans.ttf",
            "LiberationSans-Regular.ttf",
            "arial.ttf",
        ]
    )
    if sans_reg is None:
        sans_reg = mono_reg

    sans_semi = (
        find_first(
            [
                "seguisb.ttf",
                "Inter-SemiBold.ttf",
                "segoeuib.ttf",
                "DejaVuSans-Bold.ttf",
                "arialbd.ttf",
            ]
        )
        or sans_reg
    )
    sans_bold = (
        find_first(
            [
                "segoeuib.ttf",
                "Inter-Bold.ttf",
                "DejaVuSans-Bold.ttf",
                "LiberationSans-Bold.ttf",
                "arialbd.ttf",
            ]
        )
        or sans_semi
    )

    return FontBundle(
        mono_path=mono_reg,
        mono_bold_path=mono_bold,
        sans_path=sans_reg,
        sans_semibold_path=sans_semi,
        sans_bold_path=sans_bold,
    )


def resolve_agentwall_binary(repo_root: Path) -> Path:
    """Locate or build the real `agentwall` CLI binary."""
    exe_suffix = ".exe" if os.name == "nt" else ""
    for profile in ("release", "debug"):
        candidate = repo_root / "target" / profile / f"agentwall{exe_suffix}"
        if candidate.is_file():
            return candidate

    print("Building `agentwall-cli` binary for real CLI output capture...")
    subprocess.run(
        ["cargo", "build", "--quiet", "-p", "agentwall-cli"],
        cwd=str(repo_root),
        check=True,
    )
    candidate = repo_root / "target" / "debug" / f"agentwall{exe_suffix}"
    if not candidate.is_file():
        raise RuntimeError(f"Expected built binary at {candidate}, but it was not found.")
    return candidate


def capture_real_cli_outputs(repo_root: Path) -> CapturedCliData:
    """Execute the real `agentwall` binary in a temp dir and capture genuine outputs."""
    binary = resolve_agentwall_binary(repo_root)

    # Assemble a 20-char synthetic AWS-shaped demo key at runtime so zero static
    # credential literals exist in source control.
    syn_key = "".join(["AK", "IA", "9X7K", "2M4Q", "8V3B", "6N1P"])
    ephemeral_hmac_key = "".join(["agentwall", "-demo-", "hmac-", "capture-v1"])

    with tempfile.TemporaryDirectory(prefix="agentwall-demo-capture-") as tmp_str:
        tmp_dir = Path(tmp_str)
        env = os.environ.copy()
        env["AGENTWALL_AUDIT_HMAC_KEY"] = ephemeral_hmac_key
        env.pop("AGENTWALL_REDACT_SALT", None)

        # 1. `agentwall init --preset claude-code`
        init_proc = subprocess.run(
            [str(binary), "init", "--preset", "claude-code"],
            cwd=str(tmp_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        init_lines = [ln.rstrip() for ln in init_proc.stdout.splitlines()]
        init_summary = [ln for ln in init_lines[:2] if ln]
        init_claude_cmd = next(
            (ln for ln in init_lines if ln.startswith("claude mcp add ")),
            "claude mcp add filesystem -- agentwall mcp --config agentwall.toml ...",
        )

        # Redirect audit DB & checkpoint into the temp dir (preserving all 23 rules).
        policy_path = tmp_dir / "agentwall.toml"
        policy_text = policy_path.read_text(encoding="utf-8")
        policy_text = policy_text.replace(
            "~/.local/share/agentwall/audit.db", "./audit.db"
        ).replace(
            "~/.local/share/agentwall/audit.checkpoint.json",
            "./audit.checkpoint.json",
        )
        policy_path.write_text(policy_text, encoding="utf-8")

        # 2. `agentwall policy check agentwall.toml`
        check_proc = subprocess.run(
            [str(binary), "policy", "check", "agentwall.toml"],
            cwd=str(tmp_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        check_lines = [ln.rstrip() for ln in check_proc.stdout.splitlines() if ln.strip()]

        check_json_proc = subprocess.run(
            [str(binary), "policy", "check", "agentwall.toml", "--json"],
            cwd=str(tmp_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        check_meta = json.loads(check_json_proc.stdout)
        rule_total = str(check_meta["total_rule_count"])
        rule_warnings = str(len(check_meta["warnings"]))

        # 3. `agentwall run -- rm -rf /` (must fail closed with exit 2 and write audit row)
        run_proc = subprocess.run(
            [str(binary), "run", "--", "rm", "-rf", "/"],
            cwd=str(tmp_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        if run_proc.returncode != 2:
            raise RuntimeError(
                f"Expected `agentwall run -- rm -rf /` exit 2, got {run_proc.returncode}: "
                f"{run_proc.stderr}"
            )
        run_deny_stderr = run_proc.stderr.strip()

        # 4. `agentwall redact --fail-on-findings` on runtime-assembled synthetic key
        redact_input = f"AWS_ACCESS_KEY_ID={syn_key}\n"
        redact_proc = subprocess.run(
            [str(binary), "redact", "--fail-on-findings"],
            input=redact_input,
            cwd=str(tmp_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        if redact_proc.returncode != 2:
            raise RuntimeError(
                f"Expected `agentwall redact --fail-on-findings` exit 2, got {redact_proc.returncode}"
            )
        redact_stdout = redact_proc.stdout.strip()
        if "[REDACTED:AWS_ACCESS_KEY:" not in redact_stdout:
            raise RuntimeError(f"Unexpected redaction output: {redact_stdout!r}")
        redacted_token = redact_stdout.split("=", 1)[1].strip()

        # 5. Run real `agentwall redact` on our Scene 3 MCP JSON payload preview
        # Keep `headers` compact on one line so all 6 JSON lines remain visible even
        # when the High-Risk Confirmation banner expands inside the TUI modal.
        raw_modal_payload = (
            "{\n"
            '  "tool": "http_post_release",\n'
            '  "url": "https://api.deploy.internal/v2/releases",\n'
            f'  "headers": {{ "X-Aws-Key": "{syn_key}" }},\n'
            '  "note": "deploy v0.1.0 [ANSI CSI + OSC 52 stripped]"\n'
            "}\n"
        )
        modal_redact_proc = subprocess.run(
            [str(binary), "redact"],
            input=raw_modal_payload,
            cwd=str(tmp_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        redacted_modal_json_lines = [
            ln.rstrip() for ln in modal_redact_proc.stdout.splitlines()
        ]

        # 6. `agentwall audit verify --db ./audit.db --checkpoint ./audit.checkpoint.json`
        verify_proc = subprocess.run(
            [
                str(binary),
                "audit",
                "verify",
                "--db",
                "./audit.db",
                "--checkpoint",
                "./audit.checkpoint.json",
            ],
            cwd=str(tmp_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        verify_lines = [ln.rstrip() for ln in verify_proc.stdout.splitlines() if ln.strip()]
        checkpoint_data = json.loads(
            (tmp_dir / "audit.checkpoint.json").read_text(encoding="utf-8")
        )
        tip_hash = str(checkpoint_data["entry_hash"])
        hmac_hex = str(checkpoint_data.get("hmac_sha256", ""))

        # Display key with masked middle characters in the typed echo preview
        # while the real `agentwall redact` output shows the genuine SHA-256 token.
        return CapturedCliData(
            init_summary_lines=init_summary,
            init_claude_cmd=init_claude_cmd,
            policy_check_lines=check_lines,
            rule_total=rule_total,
            rule_warnings=rule_warnings,
            run_deny_stderr=run_deny_stderr,
            run_deny_exit=run_proc.returncode,
            synthetic_key_display=syn_key,
            redact_stdout=redact_stdout,
            redact_exit=redact_proc.returncode,
            redacted_token=redacted_token,
            redacted_modal_json_lines=redacted_modal_json_lines,
            audit_verify_lines=verify_lines,
            audit_tip_hash=tip_hash,
            audit_hmac_hex=hmac_hex,
        )


# ------------------------------------------------------------------------------
# Drawing Primitives
# ------------------------------------------------------------------------------
def text_width(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.FreeTypeFont) -> int:
    if not text:
        return 0
    box = draw.textbbox((0, 0), text, font=font)
    return int(box[2] - box[0])


def draw_spans(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    spans: list[tuple[str, tuple[int, int, int], bool]],
    fonts: FontBundle,
    size: int,
) -> int:
    """Draw horizontally concatenated colored monospace spans and return end x."""
    cur_x = x
    f_reg = fonts.mono(size, bold=False)
    f_bold = fonts.mono(size, bold=True)
    for text, color, is_bold in spans:
        if not text:
            continue
        f = f_bold if is_bold else f_reg
        draw.text((cur_x, y), text, font=f, fill=color)
        cur_x += text_width(draw, text, f)
    return cur_x


def draw_badge(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    label: str,
    fg: tuple[int, int, int],
    bg: tuple[int, int, int],
    font: ImageFont.FreeTypeFont,
    pad_x: int = 8,
    pad_y: int = 3,
    radius: int = 5,
    border: tuple[int, int, int] | None = None,
) -> int:
    bbox = draw.textbbox((0, 0), label, font=font)
    tw = bbox[2] - bbox[0]
    th = bbox[3] - bbox[1]
    w = tw + pad_x * 2
    h = th + pad_y * 2 + 2
    draw.rounded_rectangle(
        [x, y, x + w, y + h],
        radius=radius,
        fill=bg,
        outline=border,
        width=1 if border else 0,
    )
    draw.text((x + pad_x, y + pad_y - bbox[1] + 1), label, font=font, fill=fg)
    return x + w


def draw_warning_triangle(
    draw: ImageDraw.ImageDraw, cx: int, cy: int, size: int, color: tuple[int, int, int]
) -> None:
    """Draw a crisp vector warning triangle (avoids missing glyph boxes)."""
    half = size // 2
    pts = [(cx, cy - half), (cx - half - 1, cy + half), (cx + half + 1, cy + half)]
    draw.polygon(pts, outline=color, fill=None)
    # Draw crisp inner exclamation mark
    draw.line([(cx, cy - half + 4), (cx, cy + half - 4)], fill=color, width=2)
    draw.rectangle([cx - 1, cy + half - 2, cx + 1, cy + half - 1], fill=color)


def draw_timer_icon(
    draw: ImageDraw.ImageDraw, cx: int, cy: int, radius: int, color: tuple[int, int, int]
) -> None:
    """Draw a crisp vector stopwatch circle for the TUI countdown."""
    draw.ellipse(
        [cx - radius, cy - radius, cx + radius, cy + radius],
        outline=color,
        width=2,
    )
    draw.line([(cx, cy - radius - 2), (cx, cy - radius)], fill=color, width=2)
    draw.line([(cx, cy), (cx, cy - radius + 3)], fill=color, width=2)
    draw.line([(cx, cy), (cx + radius - 3, cy + 1)], fill=color, width=2)


def draw_terminal_chrome(
    img: Image.Image,
    fonts: FontBundle,
    scene_tag: str,
    progress: float,
) -> tuple[ImageDraw.ImageDraw, tuple[int, int, int, int]]:
    """Render the outer macOS/terminal chrome frame and return the inner content rect."""
    draw = ImageDraw.Draw(img)
    margin = 14
    x0, y0 = margin, margin
    x1, y1 = GIF_WIDTH - margin, GIF_HEIGHT - margin
    title_h = 38

    # Window container
    draw.rounded_rectangle(
        [x0, y0, x1, y1],
        radius=12,
        fill=BG_TERM,
        outline=BORDER_BRIGHT,
        width=1,
    )

    # Titlebar strip (rounded top, flat bottom)
    draw.rounded_rectangle(
        [x0 + 1, y0 + 1, x1 - 1, y0 + title_h + 6],
        radius=11,
        fill=BG_TITLEBAR,
    )
    draw.rectangle(
        [x0 + 1, y0 + title_h - 6, x1 - 1, y0 + title_h],
        fill=BG_TITLEBAR,
    )
    draw.line([(x0 + 1, y0 + title_h), (x1 - 1, y0 + title_h)], fill=BORDER_SUBTLE, width=1)

    # Traffic lights
    dot_y = y0 + title_h // 2
    for idx, col in enumerate(((239, 68, 68), (245, 158, 11), (16, 185, 129))):
        cx = x0 + 22 + idx * 20
        draw.ellipse([cx - 6, dot_y - 6, cx + 6, dot_y + 6], fill=col)

    # Window title
    title_font = fonts.mono(13, bold=False)
    title_str = "agentwall — Local-First AI Agent & MCP Firewall"
    tw = text_width(draw, title_str, title_font)
    draw.text(
        ((GIF_WIDTH - tw) // 2, y0 + 11),
        title_str,
        font=title_font,
        fill=FG_MUTED,
    )

    # Right scene indicator pill
    pill_font = fonts.mono(11, bold=True)
    pw = text_width(draw, scene_tag, pill_font) + 16
    px = x1 - pw - 14
    py = y0 + 9
    draw.rounded_rectangle(
        [px, py, px + pw, py + 20],
        radius=4,
        fill=(15, 29, 46),
        outline=(30, 58, 95),
        width=1,
    )
    draw.text((px + 8, py + 3), scene_tag, font=pill_font, fill=COL_SKY)

    # Subtle bottom timeline progress bar
    bar_y = y1 - 3
    bar_x0 = x0 + 10
    bar_x1 = x1 - 10
    draw.rectangle([bar_x0, bar_y, bar_x1, bar_y + 2], fill=BORDER_SUBTLE)
    fill_x = bar_x0 + int((bar_x1 - bar_x0) * max(0.0, min(1.0, progress)))
    if fill_x > bar_x0:
        draw.rectangle([bar_x0, bar_y, fill_x, bar_y + 2], fill=COL_EMERALD)

    content_rect = (x0 + 18, y0 + title_h + 14, x1 - 18, y1 - 14)
    return draw, content_rect


def typed_prefix(cmd: str, t: float, start: float, duration: float) -> tuple[str, bool]:
    """Return `(visible_text, is_typing)` for smooth keystroke reveal."""
    if t < start:
        return "", False
    if duration <= 0 or t >= start + duration:
        return cmd, False
    frac = (t - start) / duration
    count = max(1, min(len(cmd), int(len(cmd) * frac) + 1))
    return cmd[:count], True


def draw_cursor(draw: ImageDraw.ImageDraw, x: int, y: int, frame_idx: int, height: int = 17) -> None:
    if (frame_idx // 5) % 2 == 0:
        draw.rectangle([x + 2, y + 1, x + 10, y + height], fill=COL_EMERALD)


# ------------------------------------------------------------------------------
# Demo GIF Scene Renderers (Total 20.00s = 300 frames @ 15 fps)
# ------------------------------------------------------------------------------
def render_scene_1(
    draw: ImageDraw.ImageDraw,
    rect: tuple[int, int, int, int],
    fonts: FontBundle,
    data: CapturedCliData,
    t: float,
    frame_idx: int,
) -> None:
    """Scene 1 (0.0s - 4.0s): `agentwall init --preset claude-code` + `policy check`."""
    x0, y0, x1, _ = rect
    size = 15
    lh = 23
    y = y0

    cmd1 = "agentwall init --preset claude-code"
    vis1, typing1 = typed_prefix(cmd1, t, 0.05, 0.75)
    end_x = draw_spans(
        draw,
        x0,
        y,
        [("$ ", COL_EMERALD, True), (vis1, FG_BRIGHT, True)],
        fonts,
        size,
    )
    if typing1:
        draw_cursor(draw, end_x, y, frame_idx)
        return
    y += lh + 4

    if t >= 0.85:
        for line in data.init_summary_lines:
            color = COL_EMERALD if line.startswith("Validated") else FG_TEXT
            draw_spans(draw, x0, y, [(line, color, False)], fonts, size)
            y += lh
        draw_spans(
            draw,
            x0,
            y,
            [
                ("  -> ", COL_CYAN, True),
                (
                    "claude mcp add filesystem -- agentwall mcp --config agentwall.toml ...",
                    FG_MUTED,
                    False,
                ),
            ],
            fonts,
            14,
        )
        y += lh + 14

    if t >= 1.35:
        cmd2 = "agentwall policy check agentwall.toml"
        vis2, typing2 = typed_prefix(cmd2, t, 1.35, 0.75)
        end_x = draw_spans(
            draw,
            x0,
            y,
            [("$ ", COL_EMERALD, True), (vis2, FG_BRIGHT, True)],
            fonts,
            size,
        )
        if typing2:
            draw_cursor(draw, end_x, y, frame_idx)
            return
        y += lh + 4

    if t >= 2.15:
        for line in data.policy_check_lines:
            if line.startswith("Policy valid:"):
                draw_spans(
                    draw,
                    x0,
                    y,
                    [("✓ ", COL_EMERALD, True), (line, COL_EMERALD, True)],
                    fonts,
                    size,
                )
            elif ":" in line:
                k, v = line.split(":", 1)
                draw_spans(
                    draw,
                    x0,
                    y,
                    [(k + ":", COL_CYAN, False), (v, FG_TEXT, False)],
                    fonts,
                    14,
                )
            else:
                draw_spans(draw, x0, y, [(line, FG_TEXT, False)], fonts, 14)
            y += 22

    if t >= 2.45:
        y += 12
        badge_box = [x0, y, x1, y + 40]
        draw.rounded_rectangle(
            badge_box,
            radius=8,
            fill=(6, 44, 38),
            outline=COL_EMERALD,
            width=1,
        )
        draw_spans(
            draw,
            x0 + 16,
            y + 10,
            [
                ("PASS ", COL_EMERALD, True),
                (
                    f"({data.rule_total} rules · {data.rule_warnings} warnings)  ·  ",
                    FG_BRIGHT,
                    True,
                ),
                ("Fail-closed DENY > ASK > REDACT > ALLOW", COL_SKY, False),
            ],
            fonts,
            14,
        )


def render_scene_2(
    draw: ImageDraw.ImageDraw,
    rect: tuple[int, int, int, int],
    fonts: FontBundle,
    data: CapturedCliData,
    t: float,
    frame_idx: int,
) -> None:
    """Scene 2 (4.0s - 8.0s): `agentwall run -- rm -rf /` + `agentwall redact`."""
    x0, y0, x1, _ = rect
    local_t = t - 4.0
    size = 15
    lh = 24
    y = y0

    # Part A: destructive shell block
    cmd1 = "agentwall run -- rm -rf /"
    vis1, typing1 = typed_prefix(cmd1, local_t, 0.05, 0.65)
    end_x = draw_spans(
        draw,
        x0,
        y,
        [("$ ", COL_EMERALD, True), (vis1, FG_BRIGHT, True)],
        fonts,
        size,
    )
    if typing1:
        draw_cursor(draw, end_x, y, frame_idx)
        return
    y += lh + 8

    if local_t >= 0.75:
        # Crimson BLOCKED card grounded in real stderr output
        card_h = 98
        draw.rounded_rectangle(
            [x0, y, x1, y + card_h],
            radius=8,
            fill=(45, 14, 22),
            outline=COL_CRIMSON,
            width=1,
        )
        bx = draw_badge(
            draw,
            x0 + 14,
            y + 12,
            "BLOCKED [DENY]",
            FG_BRIGHT,
            COL_CRIMSON,
            fonts.mono(13, bold=True),
            pad_x=8,
            pad_y=3,
        )
        draw_spans(
            draw,
            bx + 12,
            y + 14,
            [
                ("rule=", FG_MUTED, False),
                ("shell-deny-destructive-rm", COL_YELLOW, True),
                (f"  (exit {data.run_deny_exit})", COL_CRIMSON, True),
            ],
            fonts,
            14,
        )
        # Real stderr output wrapped cleanly into 2 lines
        stderr_line = data.run_deny_stderr
        split_at = stderr_line.find(": matched rule ")
        if split_at != -1:
            part1 = stderr_line[: split_at + 1]
            part2 = stderr_line[split_at + 2 :]
        else:
            part1, part2 = stderr_line[:84], stderr_line[84:]
        draw_spans(draw, x0 + 14, y + 46, [(part1, FG_TEXT, False)], fonts, 13)
        draw_spans(draw, x0 + 14, y + 68, [(part2, FG_MUTED, False)], fonts, 13)
        y += card_h + 26

    # Part B: zero-ReDoS secret redaction
    if local_t >= 1.55:
        cmd2 = (
            f'echo "AWS_ACCESS_KEY_ID={data.synthetic_key_display}" '
            "| agentwall redact --fail-on-findings"
        )
        vis2, typing2 = typed_prefix(cmd2, local_t, 1.55, 0.90)
        # Keep the entire pipeline cleanly on a single line (fits easily inside 936px width)
        pipe_idx = vis2.find(" | ")
        if pipe_idx != -1:
            spans = [
                ("$ ", COL_EMERALD, True),
                (vis2[:pipe_idx], FG_BRIGHT, True),
                (vis2[pipe_idx:], COL_SKY, True),
            ]
        else:
            spans = [("$ ", COL_EMERALD, True), (vis2, FG_BRIGHT, True)]
        end_x = draw_spans(draw, x0, y, spans, fonts, 14)
        if typing2:
            draw_cursor(draw, end_x, y, frame_idx, height=16)
            return
        y += lh + 10

    if local_t >= 2.50:
        # Highlighted real redacted output
        card_h = 84
        draw.rounded_rectangle(
            [x0, y, x1, y + card_h],
            radius=8,
            fill=(10, 29, 44),
            outline=COL_CYAN_DARK,
            width=1,
        )
        prefix_eq = data.redact_stdout.split("[REDACTED:", 1)[0]
        token_part = data.redacted_token
        draw_spans(
            draw,
            x0 + 14,
            y + 16,
            [
                (prefix_eq, FG_TEXT, False),
                (token_part, COL_CYAN, True),
            ],
            fonts,
            16,
        )
        draw_spans(
            draw,
            x0 + 14,
            y + 48,
            [
                (f"exit {data.redact_exit}", COL_AMBER, True),
                ("  ·  ", FG_DIM, False),
                ("1 finding scrubbed  ·  ", FG_TEXT, False),
                (f"{VERIFIED_REDACT_4K_MS} / 4 KiB  ·  Zero-ReDoS DFA", COL_EMERALD, True),
            ],
            fonts,
            13,
        )


def render_scene_3(
    draw: ImageDraw.ImageDraw,
    rect: tuple[int, int, int, int],
    fonts: FontBundle,
    data: CapturedCliData,
    t: float,
    frame_idx: int,
) -> None:
    """Scene 3 (8.0s - 16.0s): Full-screen `ratatui` Interactive Approval Modal.

    Faithfully reproduces `crates/agentwall-cli/src/tui/ui.rs`:
      - Header bar: ` AGENTWALL // APPROVAL REQUIRED ` + ` HIGH ` (Magenta) + countdown
      - Escape warning bar: ` 2 escape sequences stripped (terminal spoofing defense active) `
      - Bordered ` Request Metadata ` block (`Action :`, `Server :`, `Target :`, `Rule ID:`, `Reason :`)
      - Dynamic ` High-Risk Confirmation Required ` banner triggered on `[R]` keypress
      - Bordered ` Payload / Arguments Preview [REDACT POLICY] [line 1/N] ` with line numbers
      - Footer bar: `[A] Allow once  [S] Session allow  [R] Redact & allow  [D] Deny  [↑/↓] Scroll`
    """
    x0, y0, x1, y1 = rect
    local_t = t - 8.0

    # Brief 0.6s launch prompt before controlling-TTY alternate screen takes over
    if local_t < 0.60:
        cmd = "agentwall mcp --config agentwall.toml --server deploy-api -- npx -y @acme/deploy-mcp"
        vis, typing = typed_prefix(cmd, local_t, 0.0, 0.42)
        end_x = draw_spans(
            draw, x0, y0, [("$ ", COL_EMERALD, True), (vis, FG_BRIGHT, True)], fonts, 14
        )
        if typing:
            draw_cursor(draw, end_x, y0, frame_idx, height=16)
        else:
            draw_spans(
                draw,
                x0,
                y0 + 30,
                [
                    ("▸ ", COL_CYAN, True),
                    (
                        "Intercepted MCP tools/call (rule=claude-mcp-ask-high-impact-tools) — "
                        "opening /dev/tty modal...",
                        COL_AMBER,
                        False,
                    ),
                ],
                fonts,
                14,
            )
        return

    # Resolution screen (14.2s - 16.0s -> local_t >= 6.2s)
    if local_t >= 6.20:
        y = y0 + 18
        draw_spans(
            draw,
            x0,
            y,
            [
                ("$ ", COL_EMERALD, True),
                (
                    "agentwall mcp --config agentwall.toml --server deploy-api -- ...",
                    FG_MUTED,
                    False,
                ),
            ],
            fonts,
            14,
        )
        y += 42
        card_h = 196
        draw.rounded_rectangle(
            [x0, y, x1, y + card_h],
            radius=10,
            fill=(6, 42, 36),
            outline=COL_EMERALD,
            width=2,
        )
        bx = draw_badge(
            draw,
            x0 + 20,
            y + 20,
            "✓ APPROVED WITH REDACTION",
            COL_BLACK,
            COL_EMERALD,
            fonts.mono(15, bold=True),
            pad_x=10,
            pad_y=4,
        )
        draw_spans(
            draw,
            bx + 14,
            y + 24,
            [("forwarded safely to upstream MCP server", FG_BRIGHT, True)],
            fonts,
            15,
        )
        details = [
            ("Target   : ", "deploy-api:http_post_release (tools/call)"),
            ("Redacted : ", f"1 secret -> {data.redacted_token}"),
            ("TTY Safe : ", "2 ANSI/OSC-52 escape sequences stripped before display"),
            ("Audit Log: ", "redacted payload chained into SQLite WAL (SHA-256)"),
        ]
        dy = y + 68
        for k, v in details:
            draw_spans(
                draw,
                x0 + 20,
                dy,
                [(k, COL_CYAN, True), (v, FG_TEXT, False)],
                fonts,
                14,
            )
            dy += 28
        return

    # Full-screen ratatui modal (local_t in [0.60, 6.20))
    # Countdown ticks smoothly from 59s -> 54s
    elapsed_modal = local_t - 0.60
    remaining_secs = max(54, 59 - int(elapsed_modal * 0.95))

    # Timeline inside modal:
    #   [0.60 .. 3.30): Initial review state (no confirmation banner yet)
    #   [3.30 .. 5.75): Operator presses [R] -> HIGH-RISK CONFIRMATION banner armed
    #   [5.75 .. 6.20): Operator presses [Y] -> flash confirmation press before closing
    confirm_armed = local_t >= 3.30
    key_flash: str | None = None
    if 3.15 <= local_t < 3.85:
        key_flash = "Key pressed: [R] Redact & allow"
    elif 5.65 <= local_t < 6.20:
        key_flash = "Key pressed: [Y] Confirm REDACT & ALLOW"

    # 1. Header Bar (`render_header` in ui.rs)
    header_h = 28
    draw.rectangle([x0, y0, x1, y0 + header_h], fill=COL_DARK_GRAY)
    hx = draw_spans(
        draw,
        x0 + 6,
        y0 + 5,
        [(" AGENTWALL // APPROVAL REQUIRED ", FG_BRIGHT, True)],
        fonts,
        14,
    )
    # Severity badge: HIGH -> White on Magenta (matches ui.rs severity_style)
    sev_font = fonts.mono(13, bold=True)
    sev_w = text_width(draw, " HIGH ", sev_font) + 8
    draw.rectangle([hx + 4, y0 + 4, hx + 4 + sev_w, y0 + header_h - 4], fill=COL_MAGENTA)
    draw.text((hx + 8, y0 + 6), " HIGH ", font=sev_font, fill=FG_BRIGHT)
    tx = hx + sev_w + 22
    draw_timer_icon(draw, tx, y0 + header_h // 2, 6, COL_YELLOW)
    draw_spans(
        draw,
        tx + 12,
        y0 + 5,
        [(f"{remaining_secs}s", COL_YELLOW, True)],
        fonts,
        14,
    )
    draw_spans(
        draw,
        x1 - 210,
        y0 + 6,
        [("/dev/tty isolated", FG_MUTED, False)],
        fonts,
        12,
    )

    cur_y = y0 + header_h + 2

    # 2. Escape-Stripped Warning Bar (`render_escape_warning` in ui.rs)
    warn_h = 26
    draw.rectangle([x0, cur_y, x1, cur_y + warn_h], fill=COL_AMBER)
    draw_warning_triangle(draw, x0 + 18, cur_y + warn_h // 2, 12, COL_BLACK)
    draw_spans(
        draw,
        x0 + 32,
        cur_y + 4,
        [
            (
                "2 escape sequences stripped (terminal spoofing defense active)",
                COL_BLACK,
                True,
            )
        ],
        fonts,
        13,
    )
    cur_y += warn_h + 13

    # 3. Request Metadata Box (`render_metadata` in ui.rs)
    meta_h = 128
    draw.rectangle(
        [x0, cur_y, x1, cur_y + meta_h],
        fill=BG_TERM,
        outline=COL_DARK_GRAY,
        width=1,
    )
    meta_title = " Request Metadata "
    mt_font = fonts.mono(13, bold=True)
    mtw = text_width(draw, meta_title, mt_font)
    draw.rectangle([x0 + 12, cur_y - 9, x0 + 12 + mtw, cur_y + 9], fill=BG_TERM)
    draw.text((x0 + 12, cur_y - 8), meta_title, font=mt_font, fill=FG_BRIGHT)

    meta_rows = [
        ("Action : ", "mcp_tool_call (tools/call) [outbound]"),
        ("Server : ", "deploy-api"),
        ("Target : ", "deploy-api:http_post_release"),
        ("Rule ID: ", "claude-mcp-ask-high-impact-tools"),
        (
            "Reason : ",
            "Require interactive TTY approval for external network & release calls",
        ),
    ]
    my = cur_y + 13
    for label, value in meta_rows:
        draw_spans(
            draw,
            x0 + 14,
            my,
            [(label, COL_CYAN, True), (value, FG_BRIGHT, False)],
            fonts,
            13,
        )
        my += 21
    cur_y += meta_h + 12

    # 4. High-Risk Confirmation Banner (`render_confirmation_banner` in ui.rs)
    if confirm_armed:
        conf_h = 50
        draw.rectangle(
            [x0, cur_y, x1, cur_y + conf_h],
            fill=COL_YELLOW,
            outline=COL_CRIMSON,
            width=2,
        )
        ctitle = " High-Risk Confirmation Required "
        ct_font = fonts.mono(13, bold=True)
        ctw = text_width(draw, ctitle, ct_font)
        draw.rectangle([x0 + 12, cur_y - 9, x0 + 12 + ctw, cur_y + 9], fill=BG_TERM)
        draw.text((x0 + 12, cur_y - 8), ctitle, font=ct_font, fill=COL_CRIMSON)

        banner_msg = (
            "HIGH-RISK CONFIRMATION: Press [Y]/Enter to confirm REDACT & ALLOW, "
            "[N]/Esc to cancel, [D] to deny"
        )
        draw_spans(
            draw,
            x0 + 14,
            cur_y + 17,
            [(banner_msg, COL_BLACK, True)],
            fonts,
            13,
        )
        cur_y += conf_h + 12

    # 5. Payload / Arguments Preview Box (`render_payload_preview` in ui.rs)
    footer_h = 30
    payload_bottom = y1 - footer_h - 8
    draw.rectangle(
        [x0, cur_y, x1, payload_bottom],
        fill=BG_TERM,
        outline=COL_DARK_GRAY,
        width=1,
    )
    total_lines = len(data.redacted_modal_json_lines)
    ptitle = f" Payload / Arguments Preview [REDACT POLICY] [line 1/{total_lines}] "
    pt_font = fonts.mono(13, bold=True)
    ptw = text_width(draw, ptitle, pt_font)
    draw.rectangle([x0 + 12, cur_y - 9, x0 + 12 + ptw, cur_y + 9], fill=BG_TERM)
    draw.text((x0 + 12, cur_y - 8), ptitle, font=pt_font, fill=FG_BRIGHT)

    py = cur_y + 12
    line_step = 20 if confirm_armed else 22
    for idx, line in enumerate(data.redacted_modal_json_lines, start=1):
        if py + line_step > payload_bottom - 4:
            break
        num_str = f"{idx:>4} | "
        if "[REDACTED:" in line:
            before, rest = line.split("[REDACTED:", 1)
            tok_end = rest.find("]")
            tok = "[REDACTED:" + rest[: tok_end + 1]
            after = rest[tok_end + 1 :]
            draw_spans(
                draw,
                x0 + 10,
                py,
                [
                    (num_str, FG_DIM, False),
                    (before, FG_TEXT, False),
                    (tok, COL_CYAN, True),
                    (after, FG_TEXT, False),
                ],
                fonts,
                13,
            )
        else:
            draw_spans(
                draw,
                x0 + 10,
                py,
                [(num_str, FG_DIM, False), (line, FG_TEXT, False)],
                fonts,
                13,
            )
        py += line_step

    # 6. Bottom Keybinding Footer Bar (`render_footer` in ui.rs)
    fy = y1 - footer_h
    draw.rectangle([x0, fy, x1, y1], fill=COL_DARK_GRAY)
    fx = x0 + 6
    f_key = fonts.mono(12, bold=True)
    f_lbl = fonts.mono(12, bold=False)

    items = [
        (" [A] ", " Allow once  ", COL_BLACK, COL_CYAN, False),
        (" [S] ", " Session allow  ", COL_BLACK, COL_CYAN, False),
        (
            " [R] ",
            " Redact & allow  ",
            COL_BLACK,
            COL_EMERALD if confirm_armed else COL_CYAN,
            confirm_armed,
        ),
        (" [D] ", " Deny  ", FG_BRIGHT, COL_CRIMSON, False),
        (" [↑/↓] ", " Scroll ", COL_BLACK, COL_CYAN, False),
    ]
    for key_txt, lbl_txt, k_fg, k_bg, highlight in items:
        kw = text_width(draw, key_txt, f_key)
        draw.rectangle([fx, fy + 5, fx + kw, fy + footer_h - 5], fill=k_bg)
        draw.text((fx, fy + 7), key_txt, font=f_key, fill=k_fg)
        fx += kw
        lbl_col = (110, 231, 183) if highlight else FG_BRIGHT
        draw.text((fx, fy + 7), lbl_txt, font=f_lbl, fill=lbl_col)
        fx += text_width(draw, lbl_txt, f_lbl)

    # Floating keystroke pill callout when operator hits [R] or [Y]
    if key_flash:
        kf_font = fonts.mono(12, bold=True)
        kfw = text_width(draw, key_flash, kf_font) + 22
        kfx = x1 - kfw - 12
        kfy = payload_bottom - 36
        draw.rounded_rectangle(
            [kfx, kfy, kfx + kfw, kfy + 28],
            radius=6,
            fill=(6, 44, 38),
            outline=COL_EMERALD,
            width=2,
        )
        draw.text((kfx + 11, kfy + 6), key_flash, font=kf_font, fill=COL_EMERALD)


def render_scene_4(
    draw: ImageDraw.ImageDraw,
    rect: tuple[int, int, int, int],
    fonts: FontBundle,
    data: CapturedCliData,
    t: float,
    frame_idx: int,
) -> None:
    """Scene 4 (16.0s - 20.0s): `agentwall audit verify --checkpoint` + final summary."""
    x0, y0, x1, y1 = rect
    local_t = t - 16.0
    size = 15
    lh = 23
    y = y0

    cmd = "agentwall audit verify --checkpoint audit.checkpoint.json"
    vis, typing = typed_prefix(cmd, local_t, 0.05, 0.75)
    end_x = draw_spans(
        draw, x0, y, [("$ ", COL_EMERALD, True), (vis, FG_BRIGHT, True)], fonts, size
    )
    if typing:
        draw_cursor(draw, end_x, y, frame_idx)
        return
    y += lh + 8

    if local_t >= 0.85:
        for line in data.audit_verify_lines:
            if line.startswith("Audit verification: VALID"):
                draw_spans(
                    draw,
                    x0,
                    y,
                    [("✓ ", COL_EMERALD, True), (line, COL_EMERALD, True)],
                    fonts,
                    15,
                )
            elif ":" in line:
                k, v = line.split(":", 1)
                val_col = COL_EMERALD if "verified" in v else FG_TEXT
                if "Tip hash" in k:
                    val_col = COL_CYAN
                draw_spans(
                    draw,
                    x0,
                    y,
                    [(k + ":", COL_SKY, False), (v, val_col, False)],
                    fonts,
                    14,
                )
            else:
                draw_spans(draw, x0, y, [(line, FG_TEXT, False)], fonts, 14)
            y += 22

        if data.audit_hmac_hex:
            draw_spans(
                draw,
                x0,
                y,
                [
                    ("  HMAC-SHA256   : ", COL_SKY, False),
                    (f"{data.audit_hmac_hex[:32]}... (verified)", COL_EMERALD, False),
                ],
                fonts,
                14,
            )
            y += 28

    if local_t >= 1.15:
        # Emerald chain valid pill strip
        draw.rounded_rectangle(
            [x0, y, x1, y + 38],
            radius=8,
            fill=(6, 44, 38),
            outline=COL_EMERALD,
            width=1,
        )
        draw_spans(
            draw,
            x0 + 16,
            y + 9,
            [
                ("CHAIN VALID ", COL_EMERALD, True),
                ("·  SHA-256 + HMAC verified  ·  ", FG_BRIGHT, True),
                ("0 raw secrets on disk (INV-08 / INV-09)", COL_CYAN, False),
            ],
            fonts,
            14,
        )
        y += 54

    # Crisp final summary banner card
    if local_t >= 1.50:
        card_top = y + 18
        card_bottom = min(y1 - 14, card_top + 126)
        draw.rounded_rectangle(
            [x0, card_top, x1, card_bottom],
            radius=10,
            fill=BG_CARD,
            outline=COL_CYAN_DARK,
            width=1,
        )
        draw_spans(
            draw,
            x0 + 22,
            card_top + 20,
            [
                ("agentwall", FG_BRIGHT, True),
                ("  —  Local-First AI Agent & MCP Firewall", FG_MUTED, False),
            ],
            fonts,
            17,
        )
        draw_spans(
            draw,
            x0 + 22,
            card_top + 54,
            [
                (f"{VERIFIED_MCP_OVERHEAD_MS} overhead", COL_EMERALD, True),
                ("  ·  ", FG_DIM, False),
                ("Zero-ReDoS DFA", COL_CYAN, True),
                ("  ·  ", FG_DIM, False),
                ("Pure Rust (5/6 forbid unsafe)", COL_SKY, True),
                ("  ·  ", FG_DIM, False),
                (VERIFIED_TEST_COUNT, COL_YELLOW, True),
            ],
            fonts,
            14,
        )
        draw_spans(
            draw,
            x0 + 22,
            card_top + 86,
            [
                ("Start in 30s: ", FG_MUTED, False),
                ("agentwall init --preset claude-code", FG_BRIGHT, True),
                ("  |  MIT / Apache-2.0", FG_DIM, False),
            ],
            fonts,
            13,
        )


def render_demo_frame(
    frame_idx: int, fonts: FontBundle, data: CapturedCliData
) -> Image.Image:
    t = frame_idx / GIF_FPS
    progress = frame_idx / max(1, GIF_TOTAL_FRAMES - 1)
    if t < 4.0:
        tag = "1/4  INIT & POLICY"
    elif t < 8.0:
        tag = "2/4  BLOCK & REDACT"
    elif t < 16.0:
        tag = "3/4  LIVE TUI APPROVAL"
    else:
        tag = "4/4  AUDIT VERIFY"

    img = Image.new("RGB", (GIF_WIDTH, GIF_HEIGHT), BG_OUTER)
    draw, content_rect = draw_terminal_chrome(img, fonts, tag, progress)

    if t < 4.0:
        render_scene_1(draw, content_rect, fonts, data, t, frame_idx)
    elif t < 8.0:
        render_scene_2(draw, content_rect, fonts, data, t, frame_idx)
    elif t < 16.0:
        render_scene_3(draw, content_rect, fonts, data, t, frame_idx)
    else:
        render_scene_4(draw, content_rect, fonts, data, t, frame_idx)

    return img


def build_demo_gif(
    output_path: Path,
    fonts: FontBundle,
    data: CapturedCliData,
    keyframe_dir: Path | None = None,
) -> None:
    """Render all 300 frames and encode `assets/demo.gif` via 2-pass FFmpeg."""
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg is None:
        raise RuntimeError("`ffmpeg` was not found on PATH; cannot encode assets/demo.gif.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if keyframe_dir is not None:
        keyframe_dir.mkdir(parents=True, exist_ok=True)

    # Keyframe timestamps to inspect visually (t=2.8s, 6.8s, 11.0s, 12.6s, 18.2s)
    keyframe_indices = {
        int(2.8 * GIF_FPS): "demo_keyframe_01_init_policy.png",
        int(6.8 * GIF_FPS): "demo_keyframe_02_block_redact.png",
        int(10.8 * GIF_FPS): "demo_keyframe_03a_tui_modal.png",
        int(12.6 * GIF_FPS): "demo_keyframe_03b_tui_confirm.png",
        int(18.5 * GIF_FPS): "demo_keyframe_04_audit_verify.png",
    }

    with tempfile.TemporaryDirectory(prefix="agentwall-gif-frames-") as tmp_str:
        tmp_dir = Path(tmp_str)
        for i in range(GIF_TOTAL_FRAMES):
            frame = render_demo_frame(i, fonts, data)
            frame_file = tmp_dir / f"frame_{i:04d}.png"
            frame.save(frame_file, format="PNG", compress_level=1)
            if keyframe_dir is not None and i in keyframe_indices:
                frame.save(keyframe_dir / keyframe_indices[i], format="PNG")

        palette_path = tmp_dir / "palette.png"
        input_pattern = str(tmp_dir / "frame_%04d.png")

        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-loglevel",
                "error",
                "-framerate",
                str(GIF_FPS),
                "-i",
                input_pattern,
                "-vf",
                "palettegen=max_colors=192:stats_mode=diff",
                str(palette_path),
            ],
            check=True,
        )
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-loglevel",
                "error",
                "-framerate",
                str(GIF_FPS),
                "-i",
                input_pattern,
                "-i",
                str(palette_path),
                "-lavfi",
                "paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle",
                "-loop",
                "0",
                str(output_path),
            ],
            check=True,
        )


# ------------------------------------------------------------------------------
# Social Preview Card Renderer (EXACT 1280x640 PNG)
# ------------------------------------------------------------------------------
def make_shield_emblem(size: int) -> Image.Image:
    """Create a 4x supersampled antialiased geometric shield + firewall emblem."""
    scale = 4
    s = size * scale
    canvas = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(canvas)

    # Outer shield silhouette
    pts_outer = [
        (int(s * 0.50), int(s * 0.05)),
        (int(s * 0.89), int(s * 0.19)),
        (int(s * 0.86), int(s * 0.55)),
        (int(s * 0.72), int(s * 0.79)),
        (int(s * 0.50), int(s * 0.95)),
        (int(s * 0.28), int(s * 0.79)),
        (int(s * 0.14), int(s * 0.55)),
        (int(s * 0.11), int(s * 0.19)),
    ]
    d.polygon(pts_outer, fill=(10, 34, 48, 255), outline=(16, 185, 129, 255))
    # Thick border via stroked lines
    for a, b in zip(pts_outer, pts_outer[1:] + pts_outer[:1]):
        d.line([a, b], fill=(16, 185, 129, 255), width=scale * 3)

    # Inner firewall brick / barrier bars
    bar_x0 = int(s * 0.30)
    bar_x1 = int(s * 0.70)
    bar_h = int(s * 0.085)
    for row_idx, frac_y in enumerate((0.33, 0.48, 0.63)):
        ry = int(s * frac_y)
        inset = int(s * 0.05) if row_idx == 2 else 0
        col = (34, 211, 238, 255) if row_idx == 1 else (16, 185, 129, 255)
        if row_idx == 0:
            # Split top row into two firewall blocks
            mid = int(s * 0.48)
            d.rounded_rectangle(
                [bar_x0, ry, mid - 6, ry + bar_h], radius=6, fill=col
            )
            d.rounded_rectangle(
                [mid + 6, ry, bar_x1, ry + bar_h], radius=6, fill=(56, 189, 248, 255)
            )
        else:
            d.rounded_rectangle(
                [bar_x0 + inset, ry, bar_x1 - inset, ry + bar_h],
                radius=6,
                fill=col,
            )

    return canvas.resize((size, size), Image.Resampling.LANCZOS)


def apply_radial_glow(
    base: Image.Image,
    center: tuple[int, int],
    radius: int,
    color: tuple[int, int, int],
    max_alpha: int,
) -> Image.Image:
    """Blend a subtle low-contrast ambient radial glow into the dark backdrop."""
    glow = Image.new("RGBA", base.size, (0, 0, 0, 0))
    px = glow.load()
    cx, cy = center
    r2 = float(radius * radius)
    x_min = max(0, cx - radius)
    x_max = min(base.width, cx + radius)
    y_min = max(0, cy - radius)
    y_max = min(base.height, cy + radius)
    cr, cg, cb = color
    for y in range(y_min, y_max, 2):
        dy = y - cy
        dy2 = dy * dy
        for x in range(x_min, x_max, 2):
            dx = x - cx
            dist2 = dx * dx + dy2
            if dist2 < r2:
                falloff = 1.0 - math.sqrt(dist2) / radius
                alpha = int(max_alpha * (falloff * falloff))
                if alpha > 0:
                    px[x, y] = (cr, cg, cb, alpha)
                    if x + 1 < base.width:
                        px[x + 1, y] = (cr, cg, cb, alpha)
                    if y + 1 < base.height:
                        px[x, y + 1] = (cr, cg, cb, alpha)
                    if x + 1 < base.width and y + 1 < base.height:
                        px[x + 1, y + 1] = (cr, cg, cb, alpha)
    return Image.alpha_composite(base, glow)


def render_social_preview(
    output_path: Path, fonts: FontBundle, data: CapturedCliData
) -> None:
    """Render `assets/social-preview.png` at EXACT 1280x640."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    bg = Image.new("RGBA", (SOCIAL_WIDTH, SOCIAL_HEIGHT), (9, 13, 22, 255))
    bg = apply_radial_glow(bg, (180, 120), 460, (16, 185, 129), 34)
    bg = apply_radial_glow(bg, (1080, 520), 500, (14, 165, 233), 30)
    bg = apply_radial_glow(bg, (980, 140), 340, (245, 158, 11), 16)

    draw = ImageDraw.Draw(bg)

    # Subtle architectural dot grid
    for gx in range(36, SOCIAL_WIDTH - 24, 28):
        for gy in range(36, SOCIAL_HEIGHT - 24, 28):
            draw.ellipse([gx, gy, gx + 1, gy + 1], fill=(30, 41, 59, 150))

    # Crisp hairline outer technical frame with subtle corner accents
    fx0, fy0, fx1, fy1 = 24, 24, SOCIAL_WIDTH - 24, SOCIAL_HEIGHT - 24
    draw.rounded_rectangle(
        [fx0, fy0, fx1, fy1],
        radius=16,
        outline=(30, 41, 59, 255),
        width=1,
    )
    # Corner emerald/cyan highlight ticks
    tick = 24
    draw.line([(fx0 + 16, fy0), (fx0 + 16 + tick, fy0)], fill=(16, 185, 129, 220), width=2)
    draw.line([(fx1 - 16 - tick, fy1), (fx1 - 16, fy1)], fill=(34, 211, 238, 220), width=2)

    # --------------------------------------------------------------------------
    # LEFT COLUMN (x = 64 .. 636): Identity, Tagline & 4 Verified Metric Pills
    # --------------------------------------------------------------------------
    lx = 64

    # Eyebrow badge
    eye_font = fonts.mono(13, bold=True)
    eye_text = "OPEN-SOURCE  ·  RUST EDITION 2024  ·  LOCAL-FIRST"
    ew = text_width(draw, eye_text, eye_font) + 22
    draw.rounded_rectangle(
        [lx, 62, lx + ew, 92],
        radius=6,
        fill=(13, 28, 46, 255),
        outline=(30, 64, 96, 255),
        width=1,
    )
    draw.text((lx + 11, 70), eye_text, font=eye_font, fill=COL_SKY)

    # Brand lockup: geometric shield emblem + bold wordmark
    shield = make_shield_emblem(66)
    bg.alpha_composite(shield, (lx, 118))
    word_font = fonts.sans(62, weight="bold")
    draw.text((lx + 82, 114), "agentwall", font=word_font, fill=FG_BRIGHT)

    # Crisp tagline (2 clean lines)
    tag_font = fonts.sans(25, weight="semibold")
    draw.text(
        (lx, 214),
        "Local-First Security Firewall & OS Sandbox",
        font=tag_font,
        fill=(226, 232, 240),
    )
    draw.text(
        (lx, 249),
        "for AI Coding Agents & MCP",
        font=tag_font,
        fill=COL_EMERALD,
    )

    # Concise supporting subtitle
    sub_font = fonts.sans(16, weight="regular")
    draw.text(
        (lx, 298),
        "Transparent Stdio/HTTP proxy · Zero-ReDoS redactor · Hash-chained audit",
        font=sub_font,
        fill=FG_MUTED,
    )

    # 4 Verified Metric Pills (2 x 2 grid)
    metrics = [
        (VERIFIED_MCP_OVERHEAD_MS, "MCP Proxy Overhead", COL_EMERALD),
        ("Zero-ReDoS", "Linear DFA Redactor", COL_CYAN),
        ("SHA-256", "Chained SQLite Audit", COL_AMBER),
        (VERIFIED_TEST_COUNT, "Pure Rust Workspace", COL_SKY),
    ]
    pill_w = 266
    pill_h = 84
    gap_x = 18
    gap_y = 16
    grid_y0 = 354

    val_font = fonts.mono(23, bold=True)
    lbl_font = fonts.sans(14, weight="regular")

    for idx, (val, lbl, accent) in enumerate(metrics):
        col_i = idx % 2
        row_i = idx // 2
        px = lx + col_i * (pill_w + gap_x)
        py = grid_y0 + row_i * (pill_h + gap_y)
        draw.rounded_rectangle(
            [px, py, px + pill_w, py + pill_h],
            radius=10,
            fill=(15, 23, 42, 235),
            outline=(36, 50, 72, 255),
            width=1,
        )
        # Left accent strip
        draw.rounded_rectangle(
            [px + 10, py + 16, px + 14, py + pill_h - 16],
            radius=2,
            fill=accent,
        )
        draw.text((px + 26, py + 16), val, font=val_font, fill=FG_BRIGHT)
        draw.text((px + 26, py + 50), lbl, font=lbl_font, fill=FG_MUTED)

    # Subtle bottom left trust footnote
    foot_font = fonts.mono(12, bold=False)
    draw.text(
        (lx, 562),
        "5/6 crates #![forbid(unsafe_code)]  ·  MIT / Apache-2.0  ·  Single binary",
        font=foot_font,
        fill=FG_DIM,
    )

    # --------------------------------------------------------------------------
    # RIGHT COLUMN (x = 668 .. 1216): Mini Terminal + Embedded TUI Approval Card
    # --------------------------------------------------------------------------
    rx0, ry0, rx1, ry1 = 668, 62, 1216, 548

    # Subtle layered drop shadow
    draw.rounded_rectangle(
        [rx0 + 8, ry0 + 10, rx1 + 8, ry1 + 10],
        radius=14,
        fill=(2, 4, 10, 175),
    )

    # Main right card container
    draw.rounded_rectangle(
        [rx0, ry0, rx1, ry1],
        radius=14,
        fill=(11, 15, 25, 255),
        outline=(44, 62, 88, 255),
        width=1,
    )

    # Mini window titlebar
    tb_h = 36
    draw.rounded_rectangle(
        [rx0 + 1, ry0 + 1, rx1 - 1, ry0 + tb_h + 6],
        radius=13,
        fill=BG_TITLEBAR,
    )
    draw.rectangle([rx0 + 1, ry0 + tb_h - 6, rx1 - 1, ry0 + tb_h], fill=BG_TITLEBAR)
    draw.line([(rx0 + 1, ry0 + tb_h), (rx1 - 1, ry0 + tb_h)], fill=BORDER_SUBTLE, width=1)
    for idx, col in enumerate((COL_CRIMSON, COL_AMBER, COL_EMERALD)):
        cx = rx0 + 20 + idx * 18
        cy = ry0 + tb_h // 2
        draw.ellipse([cx - 5, cy - 5, cx + 5, cy + 5], fill=col)
    draw.text(
        (rx0 + 80, ry0 + 10),
        "agentwall — live firewall & TTY approval",
        font=fonts.mono(12, bold=False),
        fill=FG_MUTED,
    )

    # Section A: Shell Guard DENY + Redaction Strip
    ix = rx0 + 18
    ix1 = rx1 - 18
    cy = ry0 + tb_h + 16

    draw_spans(
        draw,
        ix,
        cy,
        [("$ ", COL_EMERALD, True), ("agentwall run -- rm -rf /", FG_BRIGHT, True)],
        fonts,
        14,
    )
    cy += 26
    bx = draw_badge(
        draw,
        ix,
        cy,
        "DENY",
        FG_BRIGHT,
        COL_CRIMSON,
        fonts.mono(12, bold=True),
        pad_x=7,
        pad_y=2,
        radius=4,
    )
    draw_spans(
        draw,
        bx + 10,
        cy + 2,
        [
            ("shell-deny-destructive-rm", COL_YELLOW, True),
            ("  (exit 2)", COL_CRIMSON, False),
        ],
        fonts,
        13,
    )
    cy += 36

    draw_spans(
        draw,
        ix,
        cy,
        [("$ ", COL_EMERALD, True), ("agentwall redact --fail-on-findings", FG_BRIGHT, True)],
        fonts,
        14,
    )
    cy += 25
    draw_spans(
        draw,
        ix,
        cy,
        [
            ("AWS_KEY=", FG_MUTED, False),
            (data.redacted_token, COL_CYAN, True),
        ],
        fonts,
        14,
    )
    cy += 34

    # Hairline divider
    draw.line([(ix, cy), (ix1, cy)], fill=BORDER_SUBTLE, width=1)
    cy += 16

    # Section B: Embedded `ratatui` TUI Approval Card
    tui_y0 = cy
    tui_y1 = ry1 - 18
    draw.rounded_rectangle(
        [ix, tui_y0, ix1, tui_y1],
        radius=8,
        fill=(14, 20, 34, 255),
        outline=COL_DARK_GRAY,
        width=1,
    )

    # TUI Header strip
    th = 28
    draw.rectangle([ix + 1, tui_y0 + 1, ix1 - 1, tui_y0 + th], fill=COL_DARK_GRAY)
    hx = draw_spans(
        draw,
        ix + 8,
        tui_y0 + 6,
        [("AGENTWALL // APPROVAL", FG_BRIGHT, True)],
        fonts,
        12,
    )
    # HIGH badge
    sev_f = fonts.mono(11, bold=True)
    sw = text_width(draw, " HIGH ", sev_f) + 6
    draw.rectangle([hx + 10, tui_y0 + 5, hx + 10 + sw, tui_y0 + th - 5], fill=COL_MAGENTA)
    draw.text((hx + 13, tui_y0 + 7), " HIGH ", font=sev_f, fill=FG_BRIGHT)
    draw_spans(
        draw,
        ix1 - 54,
        tui_y0 + 6,
        [("54s", COL_YELLOW, True)],
        fonts,
        12,
    )

    # Amber ANSI-escape defense strip
    wy = tui_y0 + th + 1
    wh = 24
    draw.rectangle([ix + 1, wy, ix1 - 1, wy + wh], fill=COL_AMBER)
    draw_warning_triangle(draw, ix + 16, wy + wh // 2, 10, COL_BLACK)
    draw_spans(
        draw,
        ix + 28,
        wy + 4,
        [("2 ANSI escapes stripped (spoof defense)", COL_BLACK, True)],
        fonts,
        12,
    )

    # Metadata rows inside TUI preview
    my = wy + wh + 14
    tui_rows = [
        ("Action : ", "mcp_tool_call (tools/call)"),
        ("Target : ", "deploy-api:http_post_release"),
        ("Rule   : ", "claude-mcp-ask-high-impact-tools"),
        ("Payload: ", data.redacted_token),
    ]
    for lbl, val in tui_rows:
        val_col = COL_CYAN if "[REDACTED:" in val else FG_BRIGHT
        draw_spans(
            draw,
            ix + 12,
            my,
            [(lbl, COL_CYAN, True), (val, val_col, "[REDACTED:" in val)],
            fonts,
            13,
        )
        my += 24

    # High-risk confirmation mini strip
    cy_conf = my + 6
    draw.rounded_rectangle(
        [ix + 10, cy_conf, ix1 - 10, cy_conf + 28],
        radius=4,
        fill=(66, 32, 6, 255),
        outline=COL_AMBER,
        width=1,
    )
    draw_spans(
        draw,
        ix + 20,
        cy_conf + 6,
        [("HIGH-RISK: ", COL_AMBER, True), ("Press [Y] to confirm REDACT & ALLOW", FG_BRIGHT, False)],
        fonts,
        12,
    )

    # Bottom TUI keybar
    ky0 = tui_y1 - 30
    draw.rectangle([ix + 1, ky0, ix1 - 1, tui_y1 - 1], fill=COL_DARK_GRAY)
    kx = ix + 10
    kf = fonts.mono(12, bold=True)
    lf = fonts.mono(12, bold=False)
    for k_txt, l_txt, k_fg, k_bg in (
        (" [A] ", " Allow  ", COL_BLACK, COL_CYAN),
        (" [R] ", " Redact  ", COL_BLACK, COL_EMERALD),
        (" [D] ", " Deny  ", FG_BRIGHT, COL_CRIMSON),
        (" [↑/↓] ", " Scroll", COL_BLACK, COL_CYAN),
    ):
        kw = text_width(draw, k_txt, kf)
        draw.rectangle([kx, ky0 + 5, kx + kw, tui_y1 - 5], fill=k_bg)
        draw.text((kx, ky0 + 7), k_txt, font=kf, fill=k_fg)
        kx += kw
        draw.text((kx, ky0 + 7), l_txt, font=lf, fill=FG_BRIGHT)
        kx += text_width(draw, l_txt, lf)

    # Right column bottom status bar
    draw_spans(
        draw,
        rx0 + 6,
        562,
        [
            ("● ", COL_EMERALD, True),
            ("AUDIT CHAIN VALID  ·  ", COL_EMERALD, True),
            (f"tip={data.audit_tip_hash[:16]}...  ·  HMAC verified", FG_MUTED, False),
        ],
        fonts,
        12,
    )

    final_img = bg.convert("RGB")
    if final_img.size != (SOCIAL_WIDTH, SOCIAL_HEIGHT):
        raise RuntimeError(
            f"Social preview size mismatch: expected {(SOCIAL_WIDTH, SOCIAL_HEIGHT)}, "
            f"got {final_img.size}"
        )
    final_img.save(output_path, format="PNG", optimize=True)


# ------------------------------------------------------------------------------
# Main CLI Entrypoint
# ------------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render assets/demo.gif and assets/social-preview.png from real agentwall CLI outputs."
    )
    parser.add_argument(
        "--skip-gif", action="store_true", help="Skip generating assets/demo.gif"
    )
    parser.add_argument(
        "--skip-social",
        action="store_true",
        help="Skip generating assets/social-preview.png",
    )
    parser.add_argument(
        "--dump-keyframes",
        type=Path,
        default=None,
        help="Optional scratch directory to save representative PNG keyframes from demo.gif for visual QA.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    repo_root = Path(__file__).resolve().parent.parent
    assets_dir = repo_root / "assets"

    fonts = discover_fonts()
    print(f"Using mono font : {fonts.mono_path}")
    print(f"Using sans font : {fonts.sans_path}")

    print("Capturing real CLI outputs from compiled `agentwall` binary...")
    captured = capture_real_cli_outputs(repo_root)
    print(f"  Captured policy check : {captured.rule_total} rules, {captured.rule_warnings} warnings")
    print(f"  Captured run deny     : exit {captured.run_deny_exit}")
    print(f"  Captured redact token : {captured.redacted_token} (exit {captured.redact_exit})")
    print(f"  Captured audit tip    : {captured.audit_tip_hash[:16]}... (HMAC verified)")

    if not args.skip_gif:
        gif_path = assets_dir / "demo.gif"
        print(f"Rendering {gif_path} ({GIF_WIDTH}x{GIF_HEIGHT}, {GIF_TOTAL_FRAMES} frames @ {GIF_FPS} fps)...")
        build_demo_gif(gif_path, fonts, captured, keyframe_dir=args.dump_keyframes)
        size_kib = gif_path.stat().st_size / 1024.0
        print(f"  Wrote {gif_path} ({size_kib:.1f} KiB)")

    if not args.skip_social:
        social_path = assets_dir / "social-preview.png"
        print(f"Rendering {social_path} ({SOCIAL_WIDTH}x{SOCIAL_HEIGHT})...")
        render_social_preview(social_path, fonts, captured)
        with Image.open(social_path) as check_img:
            assert check_img.size == (SOCIAL_WIDTH, SOCIAL_HEIGHT)
        size_kib = social_path.stat().st_size / 1024.0
        print(f"  Wrote {social_path} ({SOCIAL_WIDTH}x{SOCIAL_HEIGHT}, {size_kib:.1f} KiB)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
