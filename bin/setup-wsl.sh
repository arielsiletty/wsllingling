#!/usr/bin/env bash
# Setup root untuk lingling-wsl di WSL Ubuntu.
# Jalankan: sudo bash bin/setup-wsl.sh
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WG_CONFIG_SRC="${LINGLING_WG_CONFIG:-}"
PREFIX="${LINGLING_PREFIX:-}"
IFACE="${LINGLING_WG_IFACE:-wg0}"
PREFIX_FILE="/etc/lingling-wsl/prefix"
WG_CONF="/etc/wireguard/${IFACE}.conf"
HELPER_SRC="${PROJECT_DIR}/bin/wg-lane"
HELPER_DST="/usr/local/lib/lingling-wsl/wg-lane"
SUDOERS_FILE="/etc/sudoers.d/lingling-wsl"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --config) WG_CONFIG_SRC="${2:?--config butuh path}"; shift 2 ;;
    --prefix) PREFIX="${2:?--prefix butuh nilai}"; shift 2 ;;
    --iface) IFACE="${2:?--iface butuh nilai}"; shift 2 ;;
    -h|--help)
      echo "usage: sudo bash bin/setup-wsl.sh [--config PATH] [--prefix /56] [--iface wg0]"
      exit 0
      ;;
    *) echo "argumen tidak dikenal: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$WG_CONFIG_SRC" ] || [ -z "$PREFIX" ]; then
  echo "butuh --config PATH dan --prefix /56 (atau set LINGLING_WG_CONFIG dan LINGLING_PREFIX)" >&2
  exit 2
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "setup-wsl.sh harus dijalankan sebagai root: sudo bash $0" >&2
  exit 1
fi

TARGET_USER="${SUDO_USER:-$(stat -c '%U' "$PROJECT_DIR")}"
if [ "$TARGET_USER" = "root" ] || ! id "$TARGET_USER" >/dev/null 2>&1; then
  echo "tidak bisa menentukan user non-root untuk sudoers/proxy" >&2
  exit 1
fi
TARGET_GROUP="$(id -gn "$TARGET_USER")"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"

if [ ! -r "$WG_CONFIG_SRC" ]; then
  echo "file konfigurasi WireGuard tidak ditemukan: $WG_CONFIG_SRC" >&2
  exit 1
fi

echo "[1/7] Validasi prefix dan konfigurasi WireGuard"
PREFIX="$(/usr/bin/python3 - "$PREFIX" <<'PY'
import ipaddress, sys
net = ipaddress.ip_network(sys.argv[1].strip(), strict=False)
if net.version != 6 or net.prefixlen > 64:
    raise SystemExit("prefix rotasi harus IPv6 /64 atau lebih besar, mis. /56")
if (1 << (64 - net.prefixlen)) < 2:
    raise SystemExit("prefix harus berisi lebih dari satu /64")
print(net)
PY
)"

install -d -m 700 /etc/wireguard
/usr/bin/python3 - "$WG_CONFIG_SRC" "$WG_CONF" <<'PY'
import ipaddress, os, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src, "r", encoding="utf-8", errors="replace").read().replace("\r\n", "\n").replace("\r", "\n")

# wg-quick/wg setconf rejects non-key lines such as the trailing `ping ...`
# example in Route64's config. Keep only valid Interface/Peer keys, like
# lingling's profile cleaner does.
ALLOWED = {
    "interface": {
        "privatekey": "PrivateKey", "address": "Address", "dns": "DNS",
        "mtu": "MTU", "listenport": "ListenPort", "table": "Table",
        "preup": "PreUp", "postup": "PostUp",
        "predown": "PreDown", "postdown": "PostDown",
    },
    "peer": {
        "publickey": "PublicKey", "presharedkey": "PresharedKey",
        "allowedips": "AllowedIPs", "endpoint": "Endpoint",
        "persistentkeepalive": "PersistentKeepalive",
    },
}
buckets = {"interface": [], "peer": []}
seen = {"interface": set(), "peer": set()}
section = ""
for raw in text.splitlines():
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    if line.startswith("[") and line.endswith("]"):
        section = line[1:-1].strip().lower()
        continue
    if "=" not in line or section not in ALLOWED:
        continue
    key, value = line.split("=", 1)
    low = key.strip().lower()
    name = ALLOWED[section].get(low)
    value = value.strip().strip('"')
    if not name or not value:
        continue
    # Keep the last value for duplicate keys within one section.
    if low in seen[section]:
        buckets[section] = [(n, v) for (n, v) in buckets[section] if n != name]
    seen[section].add(low)
    buckets[section].append((name, value))

values = {
    (sec, name.lower()): value
    for sec in ("interface", "peer")
    for name, value in buckets[sec]
}
required = [("interface","privatekey"),("interface","address"),("peer","publickey"),("peer","endpoint"),("peer","allowedips")]
missing = [f"{s}.{k}" for s,k in required if not values.get((s,k))]
if missing:
    raise SystemExit("konfigurasi WireGuard tidak lengkap: " + ", ".join(missing))
if not buckets["interface"] or not buckets["peer"]:
    raise SystemExit("konfigurasi WireGuard harus punya [Interface] dan [Peer]")
addr = values[("interface","address")].split(",",1)[0].strip()
iface = ipaddress.ip_interface(addr)
if iface.version != 6:
    raise SystemExit("Address WireGuard harus IPv6")
endpoint = values[("peer","endpoint")]
host, sep, port = endpoint.rpartition(":")
if not sep or not host or not port.isdigit() or not (1 <= int(port) <= 65535):
    raise SystemExit("Endpoint WireGuard harus host:port")
clean = []
for sec, title in (("interface", "Interface"), ("peer", "Peer")):
    if buckets[sec]:
        clean.append("[" + title + "]")
        clean.extend(f"{name} = {value}" for name, value in buckets[sec])
output = "\n".join(clean) + "\n"
# Write with private key kept only in /etc/wireguard (mode 600).
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as out:
    out.write(output)
os.chmod(dst, 0o600)
print("  tunnel Address =", addr)
print("  tunnel Endpoint =", endpoint)
PY
chown root:root "$WG_CONF"
chmod 600 "$WG_CONF"

echo "[2/7] Pasang wireguard-tools"
if ! command -v wg-quick >/dev/null 2>&1 || ! command -v wg >/dev/null 2>&1; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools iproute2 >/dev/null
fi
echo "  wg-quick: $(command -v wg-quick)"
echo "  wg:       $(command -v wg)"

echo "[3/7] Pastikan IPv6 aktif di WSL"
install -d -m 755 /etc/sysctl.d
cat > /etc/sysctl.d/99-lingling-wsl.conf <<'EOF'
net.ipv6.conf.all.disable_ipv6 = 0
net.ipv6.conf.default.disable_ipv6 = 0
EOF
sysctl -q -p /etc/sysctl.d/99-lingling-wsl.conf || true
echo "  disable_ipv6(all)=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)"
echo "  disable_ipv6(default)=$(cat /proc/sys/net/ipv6/conf/default/disable_ipv6)"
if ls /mnt/c/Users/*/.wslconfig >/dev/null 2>&1; then
  for f in /mnt/c/Users/*/.wslconfig; do
    if grep -qi 'networkingMode[[:space:]]*=[[:space:]]*mirrored' "$f"; then
      echo "  .wslconfig $(basename "$(dirname "$f")"): networkingMode=mirrored OK"
    else
      echo "  PERINGATAN: $f belum memakai networkingMode=mirrored; IPv6 di WSL bisa tidak tersedia" >&2
    fi
  done
fi

echo "[4/7] Pasang helper lane + sudoers sempit"
install -d -m 755 /etc/lingling-wsl
cat > "$PREFIX_FILE" <<EOF
PREFIX=$PREFIX
IFACE=$IFACE
EOF
chmod 644 "$PREFIX_FILE"
install -d -m 755 "$(dirname "$HELPER_DST")"
install -o root -g root -m 755 "$HELPER_SRC" "$HELPER_DST"

TMP_SUDO="$(mktemp)"
printf '%s ALL=(root) NOPASSWD: %s\n' "$TARGET_USER" "$HELPER_DST" > "$TMP_SUDO"
if visudo -cf "$TMP_SUDO" >/dev/null; then
  install -o root -g root -m 440 "$TMP_SUDO" "$SUDOERS_FILE"
else
  rm -f "$TMP_SUDO"
  echo "sudoers tidak valid" >&2
  exit 1
fi
rm -f "$TMP_SUDO"
echo "  prefix rotasi: $PREFIX"
echo "  helper: $HELPER_DST (sudoers untuk $TARGET_USER)"

echo "[5/7] Tulis profile user (tanpa private key)"
PROFILE_META="$(/usr/bin/python3 - "$WG_CONF" "$PREFIX" "$IFACE" <<'PY'
import ipaddress, sys
vals = {}; section = ""
for raw in open(sys.argv[1], encoding="utf-8"):
    line = raw.split("#",1)[0].strip()
    if not line: continue
    if line.startswith("[") and line.endswith("]"):
        section = line[1:-1].strip().lower(); continue
    if "=" in line:
        k,v = line.split("=",1); vals[(section,k.strip().lower())] = v.strip()
addr = vals[("interface","address")].split(",",1)[0].strip()
endpoint = vals[("peer","endpoint")]
print(addr)
print(endpoint)
PY
)"
ADDRESS="$(printf '%s\n' "$PROFILE_META" | sed -n '1p')"
ENDPOINT="$(printf '%s\n' "$PROFILE_META" | sed -n '2p')"
runuser -u "$TARGET_USER" -- env HOME="$TARGET_HOME" \
  /usr/bin/python3 - "$PREFIX" "$IFACE" "$ADDRESS" "$ENDPOINT" <<'PY'
import json, os, sys
from datetime import datetime, UTC
prefix, iface, address, endpoint = sys.argv[1:5]
path = os.path.join(os.environ["HOME"], ".config", "lingling-wsl", "profile.json")
os.makedirs(os.path.dirname(path), exist_ok=True)
data = {
    "prefix": prefix,
    "interface": iface,
    "address": address,
    "endpoint": endpoint,
    "created": datetime.now(UTC).isoformat(timespec="seconds"),
}
with open(path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
echo "  profile: $TARGET_HOME/.config/lingling-wsl/profile.json"

echo "[6/7] Nyalakan tunnel dengan wg-quick/wg-quick@$IFACE"
if [ -d /run/systemd/system ]; then
  systemctl stop "wg-quick@${IFACE}" >/dev/null 2>&1 || true
  wg-quick down "$IFACE" >/dev/null 2>&1 || true
  ip link del dev "$IFACE" >/dev/null 2>&1 || true
  systemctl enable "wg-quick@${IFACE}" >/dev/null 2>&1 || true
  systemctl start "wg-quick@${IFACE}"
else
  wg-quick down "$IFACE" >/dev/null 2>&1 || true
  ip link del dev "$IFACE" >/dev/null 2>&1 || true
  wg-quick up "$IFACE"
fi

for _ in $(seq 1 40); do
  if ip link show dev "$IFACE" >/dev/null 2>&1; then break; fi
  sleep 0.25
done
if ! ip link show dev "$IFACE" >/dev/null 2>&1; then
  echo "interface $IFACE gagal dibuat" >&2
  exit 1
fi
wg show "$IFACE" | sed -E 's/^(private key|preshared key) *=.*/\1 = <redacted>/'
ip -6 addr show dev "$IFACE"

echo "[7/7] Inisialisasi lane pertama + tes IPv6 lewat tunnel"
runuser -u "$TARGET_USER" -- env HOME="$TARGET_HOME" LINGLING_PREFIX="$PREFIX" \
  "$PROJECT_DIR/bin/lingling-rotate" init

ip -6 route show default || true
ip -6 route show | grep -E "dev ${IFACE}" || true

GATEWAY="$(/usr/bin/python3 - "$ADDRESS" <<'PYG'
import ipaddress, sys
iface = ipaddress.ip_interface(sys.argv[1])
print(iface.network.network_address + 1)
PYG
)"
echo "  tes ping6 gateway tunnel ($GATEWAY):"
ping -6 -c 1 -W 3 "$GATEWAY" || echo "  (gateway tidak menjawab ping; lanjut cek HTTP)"
echo "  tes exit IPv6 via trayek tunnel:"
EXIT6="$(curl -6 -sS --max-time 12 https://api64.ipify.org || true)"
echo "  exit IPv6: ${EXIT6:-<gagal>}"
ACTIVE="$(runuser -u "$TARGET_USER" -- env HOME="$TARGET_HOME" "$PROJECT_DIR/bin/lingling-rotate" status | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["active"])')"
echo "  lane aktif: $ACTIVE"
echo "  tes exit IPv6 di-bind ke lane aktif:"
BOUND="$(curl -6 -sS --max-time 12 --interface "$ACTIVE" https://api64.ipify.org || true)"
echo "  exit IPv6 via lane: ${BOUND:-<gagal>}"

cat <<EOF

Selesai. Tunnel $IFACE aktif dan lane pertama sudah ditambahkan ke $IFACE.

Langkah berikutnya (sebagai user $TARGET_USER, bukan root):
  cd $PROJECT_DIR
  bin/lingling-wsl run              # proxy + watcher + OpenCode (--standalone)
  # atau:
  bin/lingling-wsl serve            # terminal 1: proxy 127.0.0.1:8787
  bin/opencode-wsl                  # terminal 2: OpenCode memakai proxy

Log lane: $TARGET_HOME/.local/share/lingling-wsl/route.log
Status:   bin/lingling-wsl status
Rotasi:   bin/lingling-rotate next
EOF
