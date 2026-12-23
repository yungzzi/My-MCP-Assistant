#!/usr/bin/env bash
set -euo pipefail

# ===== 填写管理员给你的配置 =====
export BACKWIRE_URL="wss://20-24-114-78.sslip.io/ws/terminal"
export BACKWIRE_NAME="your-device-name"
export BACKWIRE_TOKEN="REPLACE_WITH_YOUR_DEVICE_TOKEN"
export BACKWIRE_WORKDIR="$HOME/mcp_work"
# ==================================

# 首次使用请先安装依赖：pip3 install websockets certifi
# 如需每次执行 Shell 前手动按 y 确认，在下面命令末尾加上 --confirm-shell
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/mcp_client.py" --allow-write --allow-shell
