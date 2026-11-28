
import sys
import os
import ctypes
import platform

def _anti_debug():
    """Detect and exit if debugger attached."""
    if platform.system().lower() == "windows":
        # Check if being debugged (IsDebuggerPresent)
        kernel32 = ctypes.windll.kernel32
        if kernel32.IsDebuggerPresent():
            os._exit(1)
        # Check remote debugger (CheckRemoteDebuggerPresent)
        pid = kernel32.GetCurrentProcess()
        debugged = ctypes.c_bool()
        if kernel32.CheckRemoteDebuggerPresent(pid, ctypes.byref(debugged)):
            if debugged.value:
                os._exit(1)
        # NtGlobalFlag (PEB offset 0x68/0xBC)
        try:
            ntdll = ctypes.windll.ntdll
            peb = ctypes.c_void_p()
            ntdll.NtQueryInformationProcess(
                kernel32.GetCurrentProcess(), 0, ctypes.byref(peb), ctypes.sizeof(peb), None
            )
            # PEB->NtGlobalFlag at offset 0x68 (x86) or 0xBC (x64)
            offset = 0xBC if sys.maxsize > 2**32 else 0x68
            flag_addr = ctypes.c_ulong.from_address(peb.value + offset)
            if flag_addr.value & 0x70:  # FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS
                os._exit(1)
        except Exception:
            pass
    else:
        # Linux: ptrace(PTRACE_TRACEME) - fails if already traced
        try:
            libc = ctypes.CDLL("libc.so.6")
            if libc.ptrace(0, 0, 0, 0) == -1:  # PTRACE_TRACEME = 0
                os._exit(1)
            # Check /proc/self/status for TracerPid
            with open("/proc/self/status", "r") as f:
                for line in f:
                    if line.startswith("TracerPid:") and int(line.split()[1]) != 0:
                        os._exit(1)
        except Exception:
            pass

    # Timing check (RDTSC delta)
    import time
    t1 = time.perf_counter_ns()
    _ = sum(range(1000))
    t2 = time.perf_counter_ns()
    if (t2 - t1) > 50_000_000:  # >50ms for trivial loop = debugger single-step
        os._exit(1)

_anti_debug()
