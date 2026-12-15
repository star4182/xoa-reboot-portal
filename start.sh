#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo "[*] 正在启动 XOA 虚拟机应急重启台..."
exec python3 app.py
