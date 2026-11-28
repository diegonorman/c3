
import os
import sys
import platform
import subprocess
import re

def _anti_vm():
    """Detect VM/Sandbox and exit."""
    system = platform.system().lower()
    indicators = []

    if system == "windows":
        # Registry checks
        vm_reg_keys = [
            r"SYSTEM\CurrentControlSet\Services\Disk\Enum",  # VMware/VirtualBox/QEMU
            r"SYSTEM\CurrentControlSet\Control\Class\{{4D36E968-E325-11CE-BFC1-08002BE10318}}",  # Video
        ]
        try:
            import winreg
            for key_path in vm_reg_keys:
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as k:
                        i = 0
                        while True:
                            val = winreg.EnumValue(k, i)
                            if any(v in str(val).lower() for v in ["vmware", "virtualbox", "vbox", "qemu", "parallels", "xen", "hyper-v"]):
                                indicators.append(f"Registry: {key_path} -> {val}")
                            i += 1
                except Exception:
                    pass
        except Exception:
            pass

        # WMI queries
        try:
            wmi_checks = [
                ("Win32_ComputerSystem", "Manufacturer", ["vmware", "innotek", "qemu", "parallels", "xen", "microsoft corporation"]),
                ("Win32_BIOS", "Manufacturer", ["vmware", "innotek", "qemu", "parallels", "xen"]),
                ("Win32_BaseBoard", "Product", ["virtualbox", "vmware", "xen"]),
            ]
            for wmi_class, prop, keywords in wmi_checks:
                out = subprocess.check_output(["wmic", wmi_class, "get", prop], stderr=subprocess.DEVNULL, text=True)
                for kw in keywords:
                    if kw in out.lower():
                        indicators.append(f"WMI: {wmi_class}.{prop} -> {kw}")
        except Exception:
            pass

        # MAC address prefixes
        try:
            import uuid
            mac = uuid.getnode()
            mac_str = f"{mac:012x}"
            vm_ouis = ["00:05:69", "00:0c:29", "00:1c:14", "00:50:56", "08:00:27", "0a:00:27", "00:16:3e", "00:1c:42"]
            if any(mac_str.startswith(oui.replace(":", "")) for oui in vm_ouis):
                indicators.append(f"MAC OUI: {mac_str[:6]}")
        except Exception:
            pass

    else:
        # Linux: DMI/SMBIOS
        dmi_paths = [
            "/sys/class/dmi/id/product_name",
            "/sys/class/dmi/id/sys_vendor",
            "/sys/class/dmi/id/board_vendor",
            "/sys/class/dmi/id/bios_vendor",
        ]
        vm_keywords = ["vmware", "virtualbox", "vbox", "qemu", "parallels", "xen", "kvm", "microsoft corporation", "innotek", "bochs"]
        for path in dmi_paths:
            try:
                with open(path, "r") as f:
                    content = f.read().lower()
                    for kw in vm_keywords:
                        if kw in content:
                            indicators.append(f"DMI: {path} -> {kw}")
            except Exception:
                pass

        # /proc/cpuinfo hypervisor flag
        try:
            with open("/proc/cpuinfo", "r") as f:
                if "hypervisor" in f.read().lower():
                    indicators.append("/proc/cpuinfo: hypervisor flag")
        except Exception:
            pass

        # Loaded kernel modules
        try:
            with open("/proc/modules", "r") as f:
                mods = f.read().lower()
                for vm_mod in ["vmw_vmci", "vmhgfs", "vboxguest", "vboxsf", "xen", "kvm", "hv_vmbus", "hv_netvsc"]:
                    if vm_mod in mods:
                        indicators.append(f"Kernel module: {vm_mod}")
        except Exception:
            pass

    # Common: suspicious environment
    suspicious_env = ["VBOX_", "VMWARE_", "QEMU_", "XEN_", "SANDBOX", "CUCKOO", "ANYRUN", "HYBRID_ANALYSIS"]
    for env_var in suspicious_env:
        if env_var in os.environ:
            indicators.append(f"Env var: {env_var}")

    if indicators:
        print(f"[Anti-VM] Detected: {', '.join(indicators)}", file=sys.stderr)
        os._exit(1)

_anti_vm()
