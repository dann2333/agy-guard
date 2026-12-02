#!/bin/sh
# Installs agy-guard into $PREFIX/bin (default ~/.local/bin) and makes sure mitmdump is available.
#   ./install.sh                     auto: use an existing mitmdump, else pipx, else a private venv
#   MITMPROXY_INSTALL=venv ./install.sh    force pipx | venv | skip
#   PREFIX=/usr/local ./install.sh   (needs write access)
set -eu

PREFIX=${PREFIX:-$HOME/.local}
HOW=${MITMPROXY_INSTALL:-auto}
here=$(cd "$(dirname "$0")" && pwd)
share=$PREFIX/share/agy-guard
bin=$PREFIX/bin

command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo "python 3.8 or newer is needed" >&2; exit 1; }
mkdir -p "$share" "$bin"

if [ "$HOW" != skip ]; then
  if [ "$HOW" = auto ]; then
    if command -v mitmdump >/dev/null 2>&1; then HOW=have
    elif command -v pipx >/dev/null 2>&1; then HOW=pipx
    else HOW=venv; fi
  fi
  case $HOW in
    have) ;;
    pipx) pipx install mitmproxy ;;
    venv)
      python3 -m venv "$share/venv"
      "$share/venv/bin/pip" install --quiet mitmproxy
      ln -sf "$share/venv/bin/mitmdump" "$bin/mitmdump" ;;
    *) echo "MITMPROXY_INSTALL must be auto, pipx, venv or skip" >&2; exit 1 ;;
  esac
fi

cp "$here/agy-guard" "$here/agy_guard.py" "$share/"
chmod +x "$share/agy-guard"
ln -sf "$share/agy-guard" "$bin/agy-guard"

echo "installed: $bin/agy-guard"
case ":$PATH:" in *":$bin:"*) ;; *) echo "note: $bin is not in PATH; add it to your shell profile" >&2 ;; esac
if PATH="$bin:$PATH" command -v mitmdump >/dev/null 2>&1; then
  PATH="$bin:$PATH" mitmdump --version | head -1
else
  echo "warning: mitmdump not found (MITMPROXY_INSTALL=skip?). Install mitmproxy 10 or newer." >&2
fi
echo "try: agy-guard --help"
