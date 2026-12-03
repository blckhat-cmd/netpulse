#!/bin/sh
# NetPulse for Kali / Linux. Run: sh run_netpulse.sh   (needs python3, already present on Kali/Ubuntu/Debian)
d=$(cd "$(dirname "$0")" && pwd)
cd "$d/src" || exit 1
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
    if [ $# -eq 0 ]; then exec "$c" -m netpulse ui; else exec "$c" -m netpulse "$@"; fi
  fi
done
echo "Python 3.8+ not found. Install it with: sudo apt install python3"
exit 1
