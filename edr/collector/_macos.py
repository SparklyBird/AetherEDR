"""macOS memory reading through Mach. ctypes only, no extra dependency.

    task_for_pid             task port of the target process (needs root)
    mach_vm_region           walk the address space (VM_REGION_BASIC_INFO_64)
    mach_vm_read_overwrite   read bytes
    proc_regionfilename      file path behind a region (libproc)

Limit: Apple restricts task_for_pid to developer tools. Root gets a task port only for a target that carries
the get-task-allow entitlement (debug builds and programs signed with it), or on a machine with SIP and AMFI
relaxed. Ordinary programs, the system Python included, are refused with kern 5, and so are Apple platform
binaries. Those report as "protected", the same idea as Windows protected processes. Full coverage on macOS
needs Apple's Endpoint Security entitlement, which a standalone tool cannot get.

Fallback: Apple's own `vmmap` tool is allowed to look where Mach says no, so the memory map of a refused
process is read from its text output (one subprocess per process, one at a time, time limited). That
gives RWX and unbacked-executable flags and mapped paths, but never the bytes: no header check, entropy or YARA.
vmmap pauses its target while it reads (its own message says "resuming target task") and resumes it on exit.
Hence a stop starts with SIGTERM, which lets vmmap resume the target, and SIGKILL only follows after a grace
period. For the same reason vmmap is not niced: a starved vmmap would hold its target paused for longer.
Set AETHER_VMMAP=0 to turn the fallback off.
"""
from __future__ import annotations

import atexit
import ctypes
import os
import re
import subprocess
import threading
import time

from .memory import MemoryAccessError, Region

SLOW = True    # a scan can cost a subprocess: the collector paces memory scans on this platform

KERN_SUCCESS = 0
KERN_INVALID_ADDRESS = 1             # mach_vm_region: no region at or above this address, the walk is done
VM_REGION_BASIC_INFO_64 = 9
VM_REGION_BASIC_INFO_COUNT_64 = 9    # sizeof(vm_region_basic_info_data_64_t) / sizeof(int)
VM_PROT_READ, VM_PROT_WRITE, VM_PROT_EXECUTE = 1, 2, 4
MAX_REGIONS = 200_000
_PATH_MAX = 4096

# Executable code loaded from here is unusual. /var/folders is the per-user temp and cache area.
_SUSP_PREFIXES = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/var/folders/",
                  "/private/var/folders/", "/Users/Shared/", "/Volumes/")


class _BasicInfo(ctypes.Structure):
    """vm_region_basic_info_data_64_t. The kernel header packs it to 4 bytes."""

    _pack_ = 4
    _fields_ = [
        ("protection", ctypes.c_int),
        ("max_protection", ctypes.c_int),
        ("inheritance", ctypes.c_uint32),
        ("shared", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("offset", ctypes.c_uint64),
        ("behavior", ctypes.c_int),
        ("user_wired_count", ctypes.c_uint16),
    ]


def classify(path: str, executable: bool) -> tuple[str, bool, bool]:
    """(kind, unbacked, suspicious_path) for one mapping. No path means anonymous memory."""
    if not path:
        return "private", True, False
    susp = path.startswith(_SUSP_PREFIXES) or "/Downloads/" in path
    return ("image" if executable else "mapped"), False, susp


def perm_string(prot: int, shared: bool) -> str:
    return (("r" if prot & VM_PROT_READ else "-") + ("w" if prot & VM_PROT_WRITE else "-")
            + ("x" if prot & VM_PROT_EXECUTE else "-") + ("s" if shared else "p"))


# --- libSystem, loaded on first use so this module also imports (for tests) on other systems ------------
_lock = threading.Lock()
_lib: ctypes.CDLL | None = None


def _load() -> ctypes.CDLL:
    global _lib
    with _lock:
        if _lib is None:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            u32, u64, i32 = ctypes.c_uint32, ctypes.c_uint64, ctypes.c_int
            lib.task_for_pid.argtypes = [u32, i32, ctypes.POINTER(u32)]
            lib.task_for_pid.restype = i32
            lib.mach_port_deallocate.argtypes = [u32, u32]
            lib.mach_port_deallocate.restype = i32
            lib.mach_vm_region.argtypes = [u32, ctypes.POINTER(u64), ctypes.POINTER(u64), i32, ctypes.c_void_p,
                                           ctypes.POINTER(u32), ctypes.POINTER(u32)]
            lib.mach_vm_region.restype = i32
            lib.mach_vm_read_overwrite.argtypes = [u32, u64, u64, u64, ctypes.POINTER(u64)]
            lib.mach_vm_read_overwrite.restype = i32
            lib.proc_regionfilename.argtypes = [i32, u64, ctypes.c_void_p, u32]
            lib.proc_regionfilename.restype = i32
            lib.self_task = ctypes.c_uint32.in_dll(lib, "mach_task_self_").value
            _lib = lib
    return _lib


def _task(pid: int) -> int:
    lib = _load()
    port = ctypes.c_uint32(0)
    kr = lib.task_for_pid(lib.self_task, pid, ctypes.byref(port))
    if kr == KERN_SUCCESS:
        return port.value
    # task_for_pid says KERN_FAILURE for both "no such process" and "not allowed"
    try:
        os.kill(pid, 0)
    except ProcessLookupError as exc:
        raise MemoryAccessError(f"pid {pid} gone", "gone") from exc
    except PermissionError:
        pass
    reason = "protected" if os.geteuid() == 0 else "denied"
    raise MemoryAccessError(f"task_for_pid({pid}) refused (kern {kr})", reason)


def _release(port: int) -> None:
    lib = _load()
    lib.mach_port_deallocate(lib.self_task, port)


def _region_path(pid: int, address: int) -> str:
    lib = _load()
    buf = ctypes.create_string_buffer(_PATH_MAX)
    n = lib.proc_regionfilename(pid, address, buf, _PATH_MAX)
    return buf.value.decode("utf-8", "replace") if n > 0 else ""


def _mach_regions(pid: int) -> list[Region]:
    lib = _load()
    task = _task(pid)
    regions: list[Region] = []
    try:
        addr = ctypes.c_uint64(0)
        while len(regions) < MAX_REGIONS:
            size = ctypes.c_uint64(0)
            info = _BasicInfo()
            count = ctypes.c_uint32(VM_REGION_BASIC_INFO_COUNT_64)
            obj = ctypes.c_uint32(0)
            kr = lib.mach_vm_region(task, ctypes.byref(addr), ctypes.byref(size), VM_REGION_BASIC_INFO_64,
                                    ctypes.byref(info), ctypes.byref(count), ctypes.byref(obj))
            if kr != KERN_SUCCESS:
                if kr != KERN_INVALID_ADDRESS and not regions:
                    raise MemoryAccessError(f"pid {pid} gone", "gone")
                break
            start, length, prot = addr.value, size.value, info.protection
            r, w, x = bool(prot & VM_PROT_READ), bool(prot & VM_PROT_WRITE), bool(prot & VM_PROT_EXECUTE)
            path = _region_path(pid, start) if r else ""
            kind, unbacked, susp = classify(path, x)
            regions.append(Region(
                start=start, size=length, perms=perm_string(prot, bool(info.shared)), kind=kind, path=path,
                readable=r, writable=w, executable=x, rwx=(r and w and x),
                unbacked=unbacked and x, susp_path=susp and x,
            ))
            if start + length >= 1 << 64:
                break
            addr.value = start + length
    finally:
        _release(task)
    return regions


# --- vmmap fallback ------------------------------------------------------------------------------------
VMMAP = "/usr/bin/vmmap"
VMMAP_ENABLED = os.environ.get("AETHER_VMMAP", "1") != "0"
VMMAP_TIMEOUT = 20.0
VMMAP_GRACE = 5.0          # seconds a vmmap that was told to stop gets to put its target back in motion
REFUSAL_MEMORY = 900.0     # seconds before a refused process is asked again
# Sealed system volume: SIP keeps injected code out of these, and they are most of the process list
_PLATFORM_PREFIXES = ("/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/",
                      "/Library/Apple/")
_vmmap_lock = threading.Lock()
_running: subprocess.Popen | None = None
_refused: dict[int, tuple[float, str, str]] = {}

# One region per row, in the layout vmmap has printed for years:
#   REGION TYPE   START - END   [ VSIZE  RSDNT  DIRTY   SWAP] PRT/MAX SHRMOD [PURGE]  REGION DETAIL
# The type can hold spaces ("mapped file"), the detail is a path, a zone or a note. Anything else is skipped.
_ROW = re.compile(
    r"^\s*(?:(?P<label>\S.*?)\s+)?(?P<start>[0-9a-fA-F]{4,})\s*-\s*(?P<end>[0-9a-fA-F]{4,})\s+\[[^\]]*\]\s+"
    r"(?P<prot>[r-][w-][x-])/[r-][w-][x-]\s+SM=(?P<sm>\S+)\s*(?P<detail>.*?)\s*$"
)
_PATH = re.compile(r"(?:^|\s)(/.*)$")


def classify_label(label: str, path: str, executable: bool) -> tuple[str, bool, bool]:
    """(kind, unbacked, suspicious_path) from a vmmap region type and its file path."""
    low = label.lower()
    if low.startswith("stack"):
        return "stack", True, False
    if low.startswith("malloc"):
        return "heap", True, False
    # "__TEXT", "__DATA_CONST" and the like are segments of a Mach-O image, even when no path is printed
    if label.startswith("__") or low.startswith("mapped file") or path:
        return ("image" if executable else "mapped"), False, classify(path, executable)[2]
    return "private", True, False


def parse_vmmap(text: str) -> list[Region]:
    """Regions from `vmmap -w -interleaved` output. Headers, legend and summary lines are skipped."""
    regions: list[Region] = []
    for line in text.splitlines():
        m = _ROW.match(line)
        if not m:
            continue
        start, end = int(m["start"], 16), int(m["end"], 16)
        if end <= start:
            continue
        r, w, x = m["prot"][0] == "r", m["prot"][1] == "w", m["prot"][2] == "x"
        found = _PATH.search(m["detail"])
        path = found.group(1) if found else ""
        kind, unbacked, susp = classify_label(m["label"] or "", path, x)
        bits = (VM_PROT_READ if r else 0) | (VM_PROT_WRITE if w else 0) | (VM_PROT_EXECUTE if x else 0)
        regions.append(Region(
            start=start, size=end - start, perms=perm_string(bits, m["sm"] in ("SHM", "ALI", "S/A")), kind=kind,
            path=path, readable=r, writable=w, executable=x, rwx=(r and w and x),
            unbacked=unbacked and x, susp_path=susp and x,
        ))
        if len(regions) >= MAX_REGIONS:
            break
    return regions


def _is_platform_binary(pid: int) -> bool:
    try:
        import psutil
        return psutil.Process(pid).exe().startswith(_PLATFORM_PREFIXES)
    except Exception:  # noqa: BLE001  gone, no permission, psutil missing: scan it like any other
        return False


def _stop(proc: subprocess.Popen) -> None:
    """Stop a vmmap. It pauses its target while it reads and resumes it when told to terminate ("vmmap:
    terminated; resuming target task"). SIGKILL cannot be caught and could leave that program frozen, so it only
    follows after the grace period."""
    proc.terminate()
    try:
        proc.communicate(timeout=VMMAP_GRACE)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()


def _stop_running() -> None:
    proc = _running
    if proc is not None and proc.poll() is None:
        try:
            _stop(proc)
        except Exception:  # noqa: BLE001
            pass


atexit.register(_stop_running)      # leaving while a vmmap is mid-run must not leave its target paused


def _run_vmmap(pid: int) -> tuple[str, str]:
    global _running
    # not niced on purpose: a starved vmmap would keep its target paused for longer
    cmd = [VMMAP, "-w", "-interleaved", str(pid)]
    with _vmmap_lock:
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                    text=True, errors="replace")
        except OSError as exc:
            raise MemoryAccessError(f"vmmap could not be started ({exc})") from exc
        _running = proc
        try:
            out, err = proc.communicate(timeout=VMMAP_TIMEOUT)
        except subprocess.TimeoutExpired as exc:
            _stop(proc)
            raise MemoryAccessError(f"vmmap needed more than {VMMAP_TIMEOUT:g}s for pid {pid}") from exc
        finally:
            _running = None
    return out, err


def _vmmap_regions(pid: int, refusal: MemoryAccessError) -> list[Region]:
    if not os.path.exists(VMMAP):
        raise refusal
    if _is_platform_binary(pid):
        raise MemoryAccessError(f"pid {pid} is a macOS system program", "protected")
    cached = _refused.get(pid)
    if cached and time.monotonic() < cached[0]:
        raise MemoryAccessError(cached[1], cached[2])
    out, err = _run_vmmap(pid)
    regions = parse_vmmap(out)
    if regions:
        _refused.pop(pid, None)
        return regions
    # no region rows: the process is gone, or vmmap was refused as well
    try:
        os.kill(pid, 0)
    except ProcessLookupError as exc:
        raise MemoryAccessError(f"pid {pid} gone", "gone") from exc
    except PermissionError:
        pass
    reason = "protected" if os.geteuid() == 0 else "denied"
    first = next((ln.strip() for ln in err.splitlines() if ln.strip()), "")
    message = f"vmmap refused pid {pid}" + (f": {first[:100]}" if first else "")
    if len(_refused) > 4096:
        _refused.clear()
    _refused[pid] = (time.monotonic() + REFUSAL_MEMORY, message, reason)
    raise MemoryAccessError(message, reason)


def enumerate_regions(pid: int) -> list[Region]:
    try:
        return _mach_regions(pid)
    except MemoryAccessError as exc:
        if exc.reason not in ("protected", "denied") or not VMMAP_ENABLED:
            raise
        return _vmmap_regions(pid, exc)


def read_memory(pid: int, address: int, size: int) -> bytes:
    if size <= 0:
        return b""
    lib = _load()
    task = _task(pid)
    try:
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_uint64(0)
        kr = lib.mach_vm_read_overwrite(task, address, size, ctypes.addressof(buf), ctypes.byref(got))
        if kr != KERN_SUCCESS:
            raise MemoryAccessError(f"read failed at {address:#x} (kern {kr})")
        return buf.raw[:got.value]
    finally:
        _release(task)
