"""Local system health for IT support: disk, memory, uptime, pending reboot (Windows + Linux, stdlib only)."""

import os
import platform
import shutil
import socket
import time
from typing import Any, Dict, List, Optional

from .core import IS_WINDOWS, Check


def _windows_memory() -> Dict[str, Any]:
    import ctypes

    class MEMSTATUS(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

    st = MEMSTATUS()
    st.dwLength = ctypes.sizeof(MEMSTATUS)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))  # type: ignore[attr-defined]
    return {"total_mb": round(st.ullTotalPhys / 1048576), "used_pct": int(st.dwMemoryLoad)}


def parse_meminfo(text: str) -> Dict[str, Any]:
    kb: Dict[str, int] = {}
    for line in text.splitlines():
        key, _, val = line.partition(":")
        if val.strip():
            kb[key.strip()] = int(val.split()[0])
    total = kb.get("MemTotal", 0)
    avail = kb.get("MemAvailable", kb.get("MemFree", 0))
    pct = round((total - avail) * 100 / total) if total else 0
    return {"total_mb": round(total / 1024), "used_pct": pct}


def _memory() -> Dict[str, Any]:
    try:
        if IS_WINDOWS:
            return _windows_memory()
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            return parse_meminfo(fh.read())
    except (OSError, AttributeError, ValueError):
        return {}


def _uptime_seconds() -> Optional[float]:
    try:
        if IS_WINDOWS:
            import ctypes
            return ctypes.windll.kernel32.GetTickCount64() / 1000.0  # type: ignore[attr-defined]
        with open("/proc/uptime", "r", encoding="utf-8") as fh:
            return float(fh.read().split()[0])
    except (OSError, AttributeError, ValueError):
        return None


def _reboot_pending() -> Optional[bool]:
    try:
        if IS_WINDOWS:
            import winreg
            keys = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"]
            for k in keys:
                try:
                    winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, k))
                    return True
                except OSError:
                    continue
            return False
        return os.path.exists("/var/run/reboot-required")
    except ImportError:
        return None


def _is_fixed_drive(root: str) -> bool:
    """Skip DVD/USB/network drives: a full disc or a read-only stick is not a PC problem."""
    try:
        import ctypes
        return ctypes.windll.kernel32.GetDriveTypeW(root) == 3  # type: ignore[attr-defined]
    except (OSError, AttributeError):
        return True


def _disks() -> List[Dict[str, Any]]:
    roots = [f"{c}:\\" for c in "CDEFGH" if os.path.exists(f"{c}:\\") and _is_fixed_drive(f"{c}:\\")] if IS_WINDOWS else ["/"]
    out = []
    for root in roots:
        try:
            u = shutil.disk_usage(root)
            out.append({"mount": root, "total_gb": round(u.total / 1e9, 1),
                        "used_pct": round(u.used * 100 / u.total, 1) if u.total else 0, "free_gb": round(u.free / 1e9, 1)})
        except OSError:
            continue
    return out


def collect_health() -> Dict[str, Any]:
    up = _uptime_seconds()
    return {"hostname": socket.gethostname(), "os": f"{platform.system()} {platform.release()}",
            "cpu_count": os.cpu_count(), "memory": _memory(), "disks": _disks(),
            "uptime_days": round(up / 86400, 1) if up is not None else None,
            "reboot_pending": _reboot_pending(), "collected": time.strftime("%Y-%m-%d %H:%M:%S")}


def health_checks(info: Dict[str, Any]) -> List[Check]:
    checks: List[Check] = []
    for d in info.get("disks", []):
        pct = d["used_pct"]
        free = d.get("free_gb", 0)
        # percent alone is misleading on big disks (85% of 4 TB is still 600 GB free)
        status = "ISSUE" if pct >= 90 and free < 20 else "WARN" if pct >= 80 and free < 50 else "GOOD"
        fix = "Free space: empty temp files and Recycle Bin, uninstall unused apps, move large files." if status != "GOOD" else ""
        checks.append(Check(f"disk_{d['mount']}", "System", f"Disk {d['mount']}", status, f"{pct}% used of {d['total_gb']} GB ({d.get('free_gb', '?')} GB free)", fix))
    mem = info.get("memory") or {}
    if mem:
        pct = mem["used_pct"]
        status = "WARN" if pct >= 90 else "GOOD"
        checks.append(Check("memory", "System", "Memory", status, f"{pct}% of {mem['total_mb']} MB in use",
                            "Close heavy apps/browser tabs or add RAM." if status == "WARN" else ""))
    days = info.get("uptime_days")
    if days is not None:
        status = "WARN" if days >= 30 else "GOOD"
        checks.append(Check("uptime", "System", "Uptime", status, f"{days} days since last restart",
                            "Use Restart (not Shut down: Windows Fast Startup keeps this counter running). It clears many driver, network and update problems." if status == "WARN" else ""))
    if info.get("reboot_pending") is True:
        checks.append(Check("reboot", "System", "Pending restart", "WARN", "The OS is waiting for a restart to finish updates.",
                            "Save work and restart the computer."))
    return checks
