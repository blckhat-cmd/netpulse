"""Local IT Support system health & diagnostics collector (zero external dependencies)."""

import os
import platform
import shutil
import socket
import subprocess
from typing import Any, Dict, List


def _read_proc_meminfo() -> Dict[str, float]:
    """Parse /proc/meminfo on Linux for memory diagnostics."""
    mem: Dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) == 2:
                    key = parts[0].strip()
                    val_kb = int(parts[1].strip().split()[0])
                    mem[key] = val_kb
        total_mb = round(mem.get("MemTotal", 0) / 1024, 1)
        avail_mb = round(mem.get("MemAvailable", mem.get("MemFree", 0)) / 1024, 1)
        used_mb = round(max(0.0, total_mb - avail_mb), 1)
        pct = round((used_mb / total_mb) * 100, 1) if total_mb > 0 else 0.0
        return {"total_mb": total_mb, "used_mb": used_mb, "available_mb": avail_mb, "used_pct": pct}
    except OSError:
        return {}


def _read_uptime_seconds() -> float:
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            return round(float(f.read().split()[0]), 1)
    except OSError:
        return 0.0


def _get_listening_sockets() -> List[str]:
    """List local listening TCP sockets using `ss` if available."""
    try:
        out = subprocess.check_output(["ss", "-tln"], text=True, stderr=subprocess.DEVNULL, timeout=3)
        lines = [line.strip() for line in out.splitlines()[1:] if line.strip()]
        return lines[:15]
    except (OSError, subprocess.SubprocessError):
        return []


def collect_system_health() -> Dict[str, Any]:
    """Gather OS, CPU, memory, disk, and network diagnostics for IT support triage."""
    disk = shutil.disk_usage("/")
    disk_total_gb = round(disk.total / (1024 ** 3), 2)
    disk_used_gb = round(disk.used / (1024 ** 3), 2)
    disk_free_gb = round(disk.free / (1024 ** 3), 2)
    disk_pct = round((disk.used / disk.total) * 100, 1) if disk.total > 0 else 0.0

    try:
        load_avg = [round(x, 2) for x in os.getloadavg()]
    except (OSError, AttributeError):
        load_avg = []

    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except OSError:
        local_ip = "127.0.0.1"

    uptime_sec = _read_uptime_seconds()
    uptime_hours = round(uptime_sec / 3600, 2) if uptime_sec else None

    return {
        "hostname": hostname,
        "local_ip": local_ip,
        "os": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count() or 1,
        "load_average_1m_5m_15m": load_avg,
        "uptime_hours": uptime_hours,
        "memory": _read_proc_meminfo(),
        "disk_root": {
            "total_gb": disk_total_gb,
            "used_gb": disk_used_gb,
            "free_gb": disk_free_gb,
            "used_pct": disk_pct,
        },
        "listening_tcp_sockets": _get_listening_sockets(),
    }
