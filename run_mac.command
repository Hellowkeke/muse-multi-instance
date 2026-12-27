#!/bin/bash
set -e
cd "$(dirname "$0")"

# Locate Python 3 (prefer Homebrew Python on Apple Silicon / Intel)
PYTHON_BIN=""
for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)"; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON_BIN="$cand"
    break
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  echo "未找到 Python 3，请先运行: brew install python python-tk"
  read -r -p "按回车键退出..."
  exit 1
fi

# Ensure psutil is installed
if ! "$PYTHON_BIN" -c "import psutil" >/dev/null 2>&1; then
  echo "正在安装依赖 psutil..."
  "$PYTHON_BIN" -m pip install --user psutil || "$PYTHON_BIN" -m pip install --break-system-packages psutil
fi

echo "正在以管理员权限启动 MUSE macOS 多开管理器（用于开启 sing-box TUN 全流量防泄漏）..."
echo "如果只需本地代理桥接，也可直接按 Ctrl+C 后运行: $PYTHON_BIN main.py"
exec sudo -E "$PYTHON_BIN" main.py
