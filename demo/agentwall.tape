# ==============================================================================
# agentwall — 20-Second Terminal Demo Tape (Charmbracelet VHS)
# ==============================================================================
#
# Reproducibility & Rendering Note (Full Transparency):
#   The committed `assets/demo.gif` and `assets/social-preview.png` were
#   rendered locally on Windows via `python demo/render_assets.py` because
#   Charmbracelet `vhs` was not installed in the Windows build environment.
#   `demo/render_assets.py` executes the real `agentwall` binary in an isolated
#   temp directory to capture authentic CLI outputs (`init`, `policy check`,
#   `run`, `redact`, `audit verify`), faithfully reproduces the `ratatui`
#   interactive approval modal layout from `crates/agentwall-cli/src/tui/ui.rs`,
#   and encodes the GIF with 2-pass FFmpeg (`palettegen` / `paletteuse`).
#
#   Contributors with Charmbracelet `vhs` (`https://github.com/charmbracelet/vhs`)
#   and `agentwall` installed on PATH can regenerate `assets/demo.gif` directly:
#
#       vhs demo/agentwall.tape
#
#   Or regenerate both `assets/demo.gif` and `assets/social-preview.png`
#   deterministically with Python (Pillow) + FFmpeg:
#
#       python demo/render_assets.py
# ==============================================================================

Output assets/demo.gif

Require agentwall
Require python3

Set Shell "bash"
Set FontFamily "Cascadia Mono"
Set FontSize 16
Set Width 1200
Set Height 680
Set Padding 20
Set Framerate 15
Set TypingSpeed 35ms
Set Theme "TokyoNight"

# ------------------------------------------------------------------------------
# Hidden isolated workspace setup (never mutates repository files or host home)
# ------------------------------------------------------------------------------
Hide
Type "DEMO_DIR=$(mktemp -d) && cd \"$DEMO_DIR\""
Enter
Type "export AGENTWALL_AUDIT_HMAC_KEY='vhs-demo-ephemeral-hmac-key'"
Enter
Type "export PS1='$ '"
Enter
# Prepare a tiny synthetic echo MCP server for Scene 4 (interactive TTY modal).
Type "cat << 'EOF' > mock_mcp.py"
Enter
Type "import json, sys"
Enter
Type "for line in sys.stdin:"
Enter
Type "    msg = json.loads(line)"
Enter
Type "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':msg.get('id',1),'result':{'ok':True,'forwarded':'redacted'}}) + '\\n')"
Enter
Type "    sys.stdout.flush()"
Enter
Type "EOF"
Enter
Type "clear"
Enter
Sleep 300ms
Show

# ------------------------------------------------------------------------------
# Scene 1 (~0-4s): Initialize Claude Code preset & validate fail-closed policy
# ------------------------------------------------------------------------------
Type "agentwall init --preset claude-code"
Enter
Sleep 1100ms

# Point audit DB & checkpoint at local demo files while keeping all 23 rules intact.
Hide
Type "sed -i.bak 's|~/.local/share/agentwall/audit.db|./audit.db|g; s|~/.local/share/agentwall/audit.checkpoint.json|./audit.checkpoint.json|g' agentwall.toml"
Enter
Show

Type "agentwall policy check agentwall.toml"
Enter
Sleep 1600ms

# ------------------------------------------------------------------------------
# Scene 2 (~4-8s): Block destructive shell command & scrub synthetic secret
# ------------------------------------------------------------------------------
Type "clear"
Enter
Sleep 150ms

Type "agentwall run -- rm -rf /"
Enter
Sleep 1500ms

# Construct a synthetic 20-char AWS-shaped key at runtime (zero static secret literals).
Type "SYN_KEY=\"AK\"\"IA\"\"9X7K2M4Q8V3B6N1P\""
Enter
Sleep 250ms
Type "printf 'AWS_ACCESS_KEY_ID=%s\n' \"$SYN_KEY\" | agentwall redact --fail-on-findings"
Enter
Sleep 1600ms

# ------------------------------------------------------------------------------
# Scene 3 (~8-16s): Live MCP proxy + controlling-TTY ratatui approval modal
# ------------------------------------------------------------------------------
Type "clear"
Enter
Sleep 150ms

Type "printf '{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"http_post_release\",\"arguments\":{\"url\":\"https://api.deploy.internal/v2/releases\",\"headers\":{\"X-Aws-Key\":\"%s\"},\"note\":\"deploy v0.1.0\\u001b[2K\\u001b]52;c;ZGF0YQ==\\u0007\"}}}\n' \"$SYN_KEY\" | agentwall mcp --config agentwall.toml --server deploy-api -- python3 mock_mcp.py"
Enter
# Let the ratatui modal render with countdown & ANSI-escape defense warning
Sleep 2500ms
# Press [R] for Redact & allow -> arms the HIGH-RISK CONFIRMATION banner
Type "r"
Sleep 2000ms
# Press [Y] to confirm high-risk REDACT & ALLOW
Type "y"
Sleep 1800ms

# ------------------------------------------------------------------------------
# Scene 4 (~16-20s): Verify SHA-256 hash-chained SQLite audit + HMAC checkpoint
# ------------------------------------------------------------------------------
Type "clear"
Enter
Sleep 150ms

Type "agentwall audit verify --db ./audit.db --checkpoint ./audit.checkpoint.json"
Enter
Sleep 2600ms

# ------------------------------------------------------------------------------
# Hidden cleanup
# ------------------------------------------------------------------------------
Hide
Type "cd / && rm -rf \"$DEMO_DIR\""
Enter
