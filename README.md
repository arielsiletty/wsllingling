# wsllingling

Lingling untuk WSL Ubuntu: rotasi lane `/64` dari blok `/56` Route64 lewat WireGuard (`wg-quick`), proxy lokal, dan watcher OpenCode.

## Kebutuhan

- WSL Ubuntu dengan systemd
- Akun [Route64](https://manager.route64.org) + config WireGuard
- `wireguard-tools`, Python 3.11+
- `opencode` di PATH

## Setup

```bash
sudo bash bin/setup-wsl.sh --config /path/ke/tunnel.conf --prefix 2001:db8:1234:5600::/56
```

Setup membuat `/etc/wireguard/wg0.conf`, helper root `wg-lane`, mengaktifkan `wg-quick@wg0`, dan menginisialisasi lane pertama.

## Pakai

```bash
lingling
```

Atau dari repo:

```bash
bin/lingling-wsl run     # proxy + watcher + OpenCode --standalone
bin/lingling-wsl serve   # proxy + watcher saja
```

## Lainnya

```bash
bin/lingling-wsl status
bin/lingling-rotate next
bin/lingling-rotate status
python3 -m unittest -v tests/test_lingling_wsl.py
```

Log: `~/.local/share/lingling-wsl/route.log`
