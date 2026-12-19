# wsllingling

Lingling WSL2: rotasi lane WireGuard + proxy lokal untuk OpenCode (TUI / OC Mini) dan Claude Code.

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

Tanpa argumen akan muncul menu: TUI OpenCode, OC Mini, atau Claude.

Atau jalankan langsung:

```bash
bin/lingling-wsl run -- mini
bin/lingling-claude --model opencode/deepseek-v4.1-flash-free -- -p "halo"
```
