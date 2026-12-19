# wsllingling

Rotasi /64 lane lewat WireGuard + proxy lokal untuk OpenCode/Claude Code di
WSL Ubuntu.

## Setup

```bash
sudo bash bin/setup-wsl.sh --config /path/ke/tunnel.conf --prefix 2001:db8:1234:5600::/56
```

Setup membuat `/etc/wireguard/wg0.conf`, helper root `wg-lane`, mengaktifkan
`wg-quick@wg0`, dan menginisialisasi lane pertama.

## Pakai

```bash
lingling
```

Tanpa argumen di TTY, `lingling` menanyakan antarmuka:

1. **TUI** — OpenCode tanpa subcommand
2. **OC Mini** — `opencode mini`
3. **Claude** — Claude Code lewat bridge Anthropic → gateway OpenCode

Untuk OC Mini/TUI, pilih sesi lama atau buat sesi baru. Untuk Claude, pilih
model gratis bernomor. Argumen eksplisit diteruskan tanpa menu.

Atau dari repo:

```bash
bin/lingling-wsl run -- mini   # proxy + watcher + OpenCode
bin/lingling-wsl serve         # proxy + watcher saja
bin/opencode-wsl               # OpenCode lewat proxy yang sudah berjalan
bin/lingling-claude --model opencode/deepseek-v4.1-flash-free -- -p "halo"
```

## Rotasi lane & recovery free limit

- Watcher memantau `~/.local/share/opencode/opencode.db` (`session_message`)
  dan berotasi pada 100 request sukses (`LINGLING_SOFT`), 200 request
  (`LINGLING_DAY`), atau segera saat error limit/429.
- `lib/lingling_wsl/opencode_plugin/index.ts` dimuat otomatis lewat
  `OPENCODE_CONFIG_CONTENT` (plugin pengguna tetap dipertahankan). Saat
  `provider.free-limit`, hook `retry` OpenCode menulis sinyal ke
  `~/.local/share/lingling-wsl/switch.jsonl`; watcher merotasi lane dan
  memindahkan proxy, lalu plugin memaksa OpenCode mengulang request setelah
  `LINGLING_RETRY_DELAY_MS` (default 1500 ms).
- Bridge Claude Code (`lib/lingling_wsl/claude_bridge.js`, Bun tertanam
  OpenCode) mengonversi `/v1/messages` ↔ chat completions, termasuk streaming
  SSE, `tool_use`/`tool_result`, pemetaan tool/parameter, rotasi lane saat 429,
  serta injeksi tool `read` sintetis untuk request internal Claude Code yang
  tidak membawa tools.

## Lainnya

```bash
bin/lingling-wsl status
bin/lingling-rotate next [--spend] [--reason ...]
bin/lingling-rotate status
python3 -m unittest -v tests/test_lingling_wsl.py
```

Log: `~/.local/share/lingling-wsl/route.log` dan
`~/.local/share/lingling-wsl/claude-bridge.log`.
