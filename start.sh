#!/usr/bin/env bash
# 反诈链接体检 · Linux / macOS 一键启动（不需要 Docker，只需要 Python 3.8+）
# 用法：bash start.sh            默认端口见 config/site.json（8080）
#       bash start.sh --port 9000
set -e
cd "$(dirname "$0")"
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
  echo "没有找到 Python 3.8 或更高版本。"
  echo "  Ubuntu/Debian: sudo apt install python3"
  echo "  CentOS/麒麟/统信: sudo yum install python3  （或 dnf）"
  exit 1
fi
export PYTHONIOENCODING=utf-8
echo "本机局域网地址（手机连同一网络后可访问）："
(hostname -I 2>/dev/null || ipconfig getifaddr en0 2>/dev/null || true) | tr ' ' '\n' | grep -E '^[0-9]+\.' | sed 's/^/  http:\/\//; s/$/:<端口>\//' || true
exec "$PY" server/app.py "$@"
