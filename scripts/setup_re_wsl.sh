#!/usr/bin/env bash
set -euo pipefail

CHECK_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --check-only) CHECK_ONLY=1 ;;
    -h|--help)
      echo "Usage: $0 [--check-only]"
      exit 0
      ;;
  esac
done

export DEBIAN_FRONTEND=noninteractive
export PATH="$PATH:/usr/local/bin:/usr/sbin:/sbin:$HOME/.local/bin:/root/go/bin"

# Normalize proxy vars for curl, pip, git (apt uses direct connection if needed)
if [ -n "${HTTP_PROXY:-}" ] && [ -z "${http_proxy:-}" ]; then export http_proxy="$HTTP_PROXY"; fi
if [ -n "${HTTPS_PROXY:-}" ] && [ -z "${https_proxy:-}" ]; then export https_proxy="$HTTPS_PROXY"; fi

run_priv() {
  if [ "${EUID:-$(id -u)}" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -E "$@"
  else
    echo "[ERR] Not root and sudo is unavailable; cannot run: $*" >&2
    return 1
  fi
}

has_py_mod() {
  python3 -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('$1') else 1)" 2>/dev/null
}

APT_PKGS=(
  upx-ucl
  wabt
  apktool
  jadx
  binwalk
  gdb
  gdb-multiarch
  qemu-user
  qemu-system-x86
  musl-tools
  elfutils
  radare2
  patchelf
  checksec
  python3-pefile
  python3-pycryptodome
  python3-lief
  python3-mcp
  python3-pil
  ropper
  cmake
  g++
  git
  curl
)

if [ "$CHECK_ONLY" -eq 0 ]; then
  echo "[Handler-RE/Pwn] Step 1/5: Installing APT RE/Pwn packages..."
  env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY run_priv apt-get -o Acquire::http::Timeout=20 update -qq || run_priv apt-get update -qq
  env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY run_priv apt-get install -y --no-install-recommends "${APT_PKGS[@]}" || {
    for p in "${APT_PKGS[@]}"; do
      env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY run_priv apt-get install -y --no-install-recommends "$p" || echo "[WARN] apt package failed: $p"
    done
  }

  echo "[Handler-RE/Pwn] Step 2/5: Installing core Python RE/Pwn packages..."
  MISSING_PIP=()
  has_py_mod pwn || MISSING_PIP+=("pwntools")
  has_py_mod z3 || MISSING_PIP+=("z3-solver")
  has_py_mod unicorn || MISSING_PIP+=("unicorn")
  has_py_mod capstone || MISSING_PIP+=("capstone")
  has_py_mod pefile || MISSING_PIP+=("pefile")
  has_py_mod Crypto || MISSING_PIP+=("pycryptodome")
  has_py_mod lief || MISSING_PIP+=("lief")
  has_py_mod ropper || MISSING_PIP+=("ropper")

  if [ "${#MISSING_PIP[@]}" -gt 0 ]; then
    if ! python3 -m pip --version >/dev/null 2>&1; then
      env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY run_priv apt-get install -y --no-install-recommends python3-pip || true
    fi
    for pkg in "${MISSING_PIP[@]}"; do
      python3 -m pip install --break-system-packages "$pkg" || \
        run_priv python3 -m pip install --break-system-packages "$pkg" || \
        echo "[WARN] pip install failed for $pkg"
    done
  else
    echo "[Handler-RE/Pwn] Core Python RE/Pwn modules already present."
  fi

  echo "[Handler-RE/Pwn] Step 3/5: Ensuring Frida CLI..."
  if ! command -v frida >/dev/null 2>&1; then
    if ! python3 -m pip install --break-system-packages frida-tools 2>/dev/null; then
      ALT_PY=""
      for cand in python3.13 python3.12 python3.11; do
        if command -v "$cand" >/dev/null 2>&1; then
          ALT_PY="$cand"
          break
        fi
      done
      if [ -n "$ALT_PY" ]; then
        FRIDA_VENV="/opt/handler-frida-venv"
        run_priv rm -rf "$FRIDA_VENV"
        run_priv "$ALT_PY" -m venv "$FRIDA_VENV"
        run_priv "$FRIDA_VENV/bin/python" -m pip install frida-tools
        for fbin in frida frida-ps frida-trace frida-ls-devices; do
          if [ -x "$FRIDA_VENV/bin/$fbin" ]; then
            run_priv ln -sf "$FRIDA_VENV/bin/$fbin" "/usr/local/bin/$fbin"
          fi
        done
      fi
    fi
  fi

  echo "[Handler-RE/Pwn] Step 4/5: Ensuring pycdc, pwninit, seccomp-tools, glibc-all-in-one..."
  if ! command -v pycdc >/dev/null 2>&1 || ! command -v pycdas >/dev/null 2>&1; then
    BUILD_DIR="/tmp/pycdc-build"
    rm -rf "$BUILD_DIR"
    git clone --depth 1 https://github.com/zrax/pycdc.git "$BUILD_DIR"
    cmake -S "$BUILD_DIR" -B "$BUILD_DIR/build" -DCMAKE_BUILD_TYPE=Release
    cmake --build "$BUILD_DIR/build" -j"$(nproc)"
    run_priv install -m 755 "$BUILD_DIR/build/pycdc" /usr/local/bin/pycdc
    run_priv install -m 755 "$BUILD_DIR/build/pycdas" /usr/local/bin/pycdas
    rm -rf "$BUILD_DIR"
  fi
  if ! command -v pwninit >/dev/null 2>&1; then
    curl -fSL --http1.1 "https://github.com/io12/pwninit/releases/download/3.3.3/pwninit" -o /tmp/pwninit
    run_priv install -m 755 /tmp/pwninit /usr/local/bin/pwninit
    rm -f /tmp/pwninit
  fi
  if ! command -v seccomp-tools >/dev/null 2>&1; then
    command -v gem >/dev/null 2>&1 || env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY run_priv apt-get install -y --no-install-recommends ruby ruby-dev build-essential
    run_priv gem install --no-document seccomp-tools || true
  fi
  if [ ! -d /opt/glibc-all-in-one/.git ]; then
    run_priv rm -rf /opt/glibc-all-in-one
    run_priv git clone --depth 1 https://github.com/matrix1001/glibc-all-in-one.git /opt/glibc-all-in-one || true
  fi

  echo "[Handler-RE/Pwn] Step 5/5: Ensuring pwndbg-mcp..."
  if ! command -v pwndbg-mcp >/dev/null 2>&1; then
    run_priv rm -rf /opt/handler-pwndbg-mcp-src
    run_priv git clone --depth 1 https://github.com/luantq0/pwndbg-mcp.git /opt/handler-pwndbg-mcp-src
    python3 -m pip install --break-system-packages --no-deps /opt/handler-pwndbg-mcp-src
  fi
fi

echo ""
echo "=== Handler WSL RE/Pwn Toolchain Status ==="
BIN_CHECKS=(
  upx wasm2wat wasm-decompile wasm2c apktool jadx binwalk
  pycdc pycdas frida gdb gdb-multiarch qemu-x86_64 qemu-aarch64
  qemu-system-x86_64 musl-gcc pwninit seccomp-tools ropper ROPgadget
  one_gadget pwndbg-mcp r2 patchelf checksec
)
MISS_COUNT=0
for b in "${BIN_CHECKS[@]}"; do
  if p="$(command -v "$b" 2>/dev/null)"; then
    echo "  [OK]   $b -> $p"
  else
    echo "  [MISS] $b"
    MISS_COUNT=$((MISS_COUNT + 1))
  fi
done

if [ -d /opt/glibc-all-in-one ]; then
  echo "  [OK]   glibc-all-in-one -> /opt/glibc-all-in-one"
else
  echo "  [MISS] glibc-all-in-one"
  MISS_COUNT=$((MISS_COUNT + 1))
fi

for pair in "pwntools:pwn" "z3:z3" "unicorn:unicorn" "capstone:capstone" "pefile:pefile" "pycryptodome:Crypto" "lief:lief" "mcp:mcp"; do
  name="${pair%%:*}"
  mod="${pair##*:}"
  if has_py_mod "$mod"; then
    echo "  [OK]   py:$name"
  else
    echo "  [MISS] py:$name"
    MISS_COUNT=$((MISS_COUNT + 1))
  fi
done

if command -v frida >/dev/null 2>&1; then
  echo "  [OK]   frida CLI: $(frida --version 2>/dev/null || echo present)"
elif has_py_mod frida; then
  echo "  [OK]   py:frida"
fi

echo "Summary: missing=$MISS_COUNT"
