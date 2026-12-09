"""macOS memory reading through Mach. ctypes only, no extra dependency.

    task_for_pid             task port of the target process (needs root)
    mach_vm_region           walk the address space (VM_REGION_BASIC_INFO_64)
    mach_vm_read_overwrite   read bytes
    proc_regionfilename      file path behind a region (libproc)

Limit: task_for_pid is refused for Apple platform binaries and hardened-runtime programs even for root
(System Integrity Protection). Those report as "protected", the same idea as Windows protected processes.
"""
from __future__ import annotations

import ctypes
import os
import threading

from .memory import MemoryAccessError, Region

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


def enumerate_regions(pid: int) -> list[Region]:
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
