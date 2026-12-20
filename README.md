# wsllingling

Lingling WSL2

## Cara pasang

1. Siapkan WSL2 Ubuntu, `python3`, `wireguard-tools`, `opencode`, dan `claude`.
2. Jalankan setup tunnel (butuh sudo):

```bash
sudo bash bin/setup-wsl.sh --config /path/ke/tunnel.conf --prefix 2001:db8:1234:5600::/56
```

3. Jalankan lingling:

```bash
bin/lingling
```

Tanpa argumen akan muncul menu (TUI, OC Mini, Claude). Opsi lain:

```bash
bin/lingling-wsl run -- mini
bin/lingling-claude --model opencode/deepseek-v4.1-flash-free -- -p "halo"
```

## Menu 4: Claude Code with opencode2api (English - simple)

1. Put the Rust adapter executable at `bin/opencode2api-serve`, or set `LINGLING_OC2_BINARY` to its path.
2. Run `bin/lingling` and choose `4`.
3. Choose a free model from the list (the same list as menu 3).
4. Optional custom provider:

```bash
export LINGLING_OC2_UPSTREAM=https://api.example.com/v1
export LINGLING_OC2_MODEL=your-model
read -rs -p 'API key: ' LINGLING_OC2_API_KEY; export LINGLING_OC2_API_KEY
bin/lingling
```

You can also run it directly:

```bash
LINGLING_CLAUDE_BRIDGE=opencode2api bin/lingling-claude --model your-model
```

You can set `LINGLING_OC2_CONTEXT_TOKENS` (default `128000`) and `CLAUDE_CODE_MAX_OUTPUT_TOKENS` (default `32000`). The log is at `~/.local/share/lingling-wsl/claude-opencode2api.log`.

### What menu 4 does (simple explanation)

Menu 4 runs Claude Code through the Rust `opencode2api` bridge instead of the built-in JavaScript bridge. A small local Bun relay forwards upstream requests with the OpenCode runtime HTTP/TLS fingerprint, while the Rust bridge handles the free-tier gateway rules (streaming with usage, OpenCode-style session/system prompt/tools, and large payload trimming). If the gateway returns a rate limit, the relay asks Lingling to rotate to a fresh lane and retries once, so menu 4 also uses Lingling lane rotation. This lets menu 4 use free models like menu 3 while keeping Claude Code's normal system prompt, tools, parameters, streaming, and context handling.
