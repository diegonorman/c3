#!/usr/bin/env python3
"""
Module: Privilege Escalation
MITRE: T1068 (Exploitation for Privilege Escalation), T1548 (Abuse Elevation Control Mechanism), T1055 (Process Injection)
"""
import os
import platform
import subprocess
import json
import glob
from typing import Dict, Any, List

from agent_base import Module, ModuleResult


class PrivescModule(Module):
    name = "privesc"
    description = "Privilege escalation enumeration and exploitation: kernel exploits, sudo, SUID, services, DLL hijacking"
    mitre_techniques = ["T1068", "T1548", "T1055", "T1574", "T1053", "T1543"]
    requires_admin = False
    platform = ["linux", "windows"]

    async def run(self, agent, params: Dict[str, Any] = None) -> ModuleResult:
        params = params or {}
        action = params.get("action", "enum")
        exploit = params.get("exploit", "")

        results = {}

        try:
            if platform.system().lower() == "linux":
                if action == "enum":
                    results = await self._enum_linux_privesc()
                elif action == "exploit":
                    results = await self._exploit_linux_privesc(exploit)
                else:
                    results = {"error": f"Unknown action: {action}"}

            elif platform.system().lower() == "windows":
                if action == "enum":
                    results = await self._enum_windows_privesc()
                elif action == "exploit":
                    results = await self._exploit_windows_privesc(exploit)
                else:
                    results = {"error": f"Unknown action: {action}"}

            return ModuleResult(
                module=self.name,
                success=True,
                output=results,
                mitre_techniques=self.mitre_techniques
            )

        except Exception as e:
            return ModuleResult(
                module=self.name,
                success=False,
                error=str(e)
            )

    # ==================== LINUX ====================

    async def _enum_linux_privesc(self) -> Dict[str, Any]:
        """Enumerate privilege escalation vectors on Linux."""
        results = {
            "kernel": {},
            "sudo": [],
            "suid": [],
            "sgid": [],
            "capabilities": [],
            "cron_jobs": [],
            "services": [],
            "path_issues": [],
            "docker": [],
            "ld_preload": [],
            "kernel_exploits": [],
        }

        # Kernel version
        try:
            with open("/proc/version", "r") as f:
                results["kernel"]["version"] = f.read().strip()
            output = subprocess.check_output(["uname", "-a"], stderr=subprocess.DEVNULL, text=True)
            results["kernel"]["uname"] = output.strip()
        except Exception:
            pass

        # Check for known vulnerable kernels
        kernel_version = results["kernel"].get("version", "")
        if kernel_version:
            # Simplified check - in reality use linux-exploit-suggester
            results["kernel_exploits"].append({
                "note": "Run linux-exploit-suggester or linuxprivchecker for detailed kernel exploit suggestions",
                "kernel": kernel_version,
            })

        # Sudo -l
        try:
            output = subprocess.check_output(["sudo", "-l"], stderr=subprocess.DEVNULL, text=True, timeout=10)
            results["sudo"].append({"current_user": output})
        except subprocess.CalledProcessError as e:
            results["sudo"].append({"current_user": e.output})
        except Exception:
            pass

        # SUID binaries
        try:
            output = subprocess.check_output(["find", "/", "-perm", "-4000", "-type", "f"], stderr=subprocess.DEVNULL, text=True, timeout=30)
            suid_bins = output.strip().split('\n')
            # Filter interesting ones
            interesting_suid = [b for b in suid_bins if any(x in b for x in [
                "nmap", "vim", "find", "bash", "more", "less", "nano", "cp", "mv", "chmod", "chown",
                "python", "perl", "ruby", "lua", "awk", "sed", "tar", "zip", "gzip", "bzip2",
                "openssl", "base64", "nc", "netcat", "socat", "wget", "curl", "ssh", "scp",
            ])]
            results["suid"] = interesting_suid[:50]
            results["suid_total"] = len(suid_bins)
        except Exception:
            pass

        # SGID binaries
        try:
            output = subprocess.check_output(["find", "/", "-perm", "-2000", "-type", "f"], stderr=subprocess.DEVNULL, text=True, timeout=30)
            results["sgid"] = output.strip().split('\n')[:50]
        except Exception:
            pass

        # File capabilities
        try:
            output = subprocess.check_output(["getcap", "-r", "/"], stderr=subprocess.DEVNULL, text=True, timeout=30)
            results["capabilities"] = output.strip().split('\n')[:50]
        except Exception:
            pass

        # Cron jobs
        cron_paths = ["/etc/crontab", "/etc/cron.d/", "/var/spool/cron/"]
        for path in cron_paths:
            if os.path.isfile(path):
                try:
                    with open(path, "r") as f:
                        results["cron_jobs"].append({"file": path, "content": f.read()})
                except Exception:
                    pass
            elif os.path.isdir(path):
                for f in glob.glob(os.path.join(path, "*")):
                    try:
                        with open(f, "r") as fp:
                            results["cron_jobs"].append({"file": f, "content": fp.read()})
                    except Exception:
                        pass

        # Systemd services (writable)
        try:
            output = subprocess.check_output(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend"], stderr=subprocess.DEVNULL, text=True)
            for line in output.strip().split('\n'):
                if line:
                    parts = line.split()
                    service = parts[0]
                    # Check if service file is writable
                    try:
                        service_path = subprocess.check_output(["systemctl", "show", "-p", "FragmentPath", service], stderr=subprocess.DEVNULL, text=True).strip()
                        if "=" in service_path:
                            svc_file = service_path.split("=", 1)[1]
                            if os.path.exists(svc_file) and os.access(svc_file, os.W_OK):
                                results["services"].append({"service": service, "path": svc_file, "writable": True})
                    except Exception:
                        pass
        except Exception:
            pass

        # PATH issues
        path_dirs = os.environ.get("PATH", "").split(":")
        for d in path_dirs:
            if d and os.path.isdir(d) and os.access(d, os.W_OK):
                results["path_issues"].append({"directory": d, "writable": True})

        # Docker socket
        if os.path.exists("/var/run/docker.sock") and os.access("/var/run/docker.sock", os.R_OK | os.W_OK):
            results["docker"].append({"socket": "/var/run/docker.sock", "accessible": True})

        # LD_PRELOAD
        if os.environ.get("LD_PRELOAD"):
            results["ld_preload"].append({"current": os.environ.get("LD_PRELOAD")})

        return results

    async def _exploit_linux_privesc(self, exploit: str) -> Dict[str, Any]:
        """Attempt privilege escalation exploits (placeholder - requires manual verification)."""
        results = {"exploit": exploit, "success": False, "note": "Exploits require manual verification and testing"}

        exploits_map = {
            "dirty_cow": "CVE-2016-5195 - Requires kernel < 4.8.3. Compile and run dirtyc0w.c",
            "dirty_pipe": "CVE-2022-0847 - Kernel 5.8-5.16.11. Use dirty_pipe exploit",
            "overlayfs": "CVE-2015-1328 - Ubuntu 12.04/14.04/15.10. overlayfs exploit",
            "pkexec": "CVE-2021-4034 - Polkit pkexec. Use PwnKit exploit",
            "sudo_heap": "CVE-2021-3156 - Sudo heap overflow. Baron Samedit exploit",
            "systemd": "CVE-2017-18078 - Systemd timer. Requires specific version",
            "docker": "Docker socket access - Run: docker run -it -v /:/host ubuntu chroot /host",
        }

        if exploit in exploits_map:
            results["details"] = exploits_map[exploit]
        else:
            results["error"] = f"Unknown exploit: {exploit}. Available: {list(exploits_map.keys())}"

        return results

    # ==================== WINDOWS ====================

    async def _enum_windows_privesc(self) -> Dict[str, Any]:
        """Enumerate privilege escalation vectors on Windows."""
        results = {
            "system_info": {},
            "patch_level": [],
            "services": [],
            "registry": [],
            "always_install_elevated": False,
            "unquoted_paths": [],
            "weak_permissions": [],
            "stored_creds": [],
            "token_privs": [],
            "dll_hijack": [],
        }

        # System info
        try:
            import wmi
            c = wmi.WMI()
            for os_info in c.Win32_OperatingSystem():
                results["system_info"] = {
                    "caption": os_info.Caption,
                    "version": os_info.Version,
                    "build": os_info.BuildNumber,
                    "arch": os_info.OSArchitecture,
                }
            for hotfix in c.Win32_QuickFixEngineering():
                results["patch_level"].append({"hotfix": hotfix.HotFixID, "installed": hotfix.InstalledOn})
        except Exception:
            pass

        # Services with weak permissions
        try:
            import win32service
            import win32api
            import win32security

            scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
            services = win32service.EnumServicesStatusEx(scm, win32service.SC_ENUM_PROCESS_INFO, win32service.SERVICE_WIN32, win32service.SERVICE_STATE_ALL)
            for svc in services:
                svc_name = svc['ServiceName']
                try:
                    svc_handle = win32service.OpenService(scm, svc_name, win32service.SERVICE_QUERY_CONFIG)
                    config = win32service.QueryServiceConfig(svc_handle)
                    binary_path = config[3]
                    # Check for unquoted paths
                    if " " in binary_path and not (binary_path.startswith('"') and '"' in binary_path[1:]):
                        results["unquoted_paths"].append({"service": svc_name, "path": binary_path})
                    # Check if binary is writable
                    if os.path.exists(binary_path.strip('"')) and os.access(binary_path.strip('"'), os.W_OK):
                        results["weak_permissions"].append({"service": svc_name, "path": binary_path, "writable": True})
                except Exception:
                    pass
        except Exception:
            pass

        # AlwaysInstallElevated
        try:
            import winreg
            for hkey in [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]:
                try:
                    key = winreg.OpenKey(hkey, r"SOFTWARE\Policies\Microsoft\Windows\Installer")
                    val, _ = winreg.QueryValueEx(key, "AlwaysInstallElevated")
                    if val == 1:
                        results["always_install_elevated"] = True
                except Exception:
                    pass
        except Exception:
            pass

        # Stored credentials
        try:
            import win32cred
            creds = win32cred.CredEnumerate()
            for cred in creds:
                results["stored_creds"].append({"target": cred.TargetName, "type": cred.Type, "user": cred.UserName})
        except Exception:
            pass

        # Token privileges
        try:
            import win32api
            import win32security
            token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
            privs = win32security.GetTokenInformation(token, win32security.TokenPrivileges)
            for priv in privs:
                name = win32security.LookupPrivilegeName(None, priv[0])
                results["token_privs"].append({"privilege": name, "enabled": bool(priv[1] & win32security.SE_PRIVILEGE_ENABLED)})
        except Exception:
            pass

        # DLL hijacking candidates (writable directories in PATH)
        path_dirs = os.environ.get("PATH", "").split(";")
        for d in path_dirs:
            if d and os.path.isdir(d) and os.access(d, os.W_OK):
                results["dll_hijack"].append({"directory": d, "writable": True})

        return results

    async def _exploit_windows_privesc(self, exploit: str) -> Dict[str, Any]:
        """Windows privilege escalation exploits (placeholder)."""
        results = {"exploit": exploit, "success": False, "note": "Exploits require manual verification"}

        exploits_map = {
            "potato": "JuicyPotato/RoguePotato - Requires SeImpersonate/SeAssignPrimaryToken. Check token privs.",
            "printnightmare": "CVE-2021-34527 - Print Spooler. Requires domain controller or specific config.",
            "zerologon": "CVE-2020-1472 - Netlogon. Domain controller only.",
            "petitpotam": "CVE-2021-36942 - EFSRPC. Coerce auth to attacker.",
            "shadowcred": "Shadow Credentials - Requires write access to computer object in AD.",
            "certipy": "AD CS abuse - ESC1-ESC14. Requires Certipy tool.",
            "always_install_elevated": "MSI install with SYSTEM - Generate malicious MSI with msfvenom.",
            "unquoted_path": "Service unquoted path - Place executable in path to hijack.",
            "weak_service_perms": "Writable service binary - Replace binary to execute as SYSTEM.",
        }

        if exploit in exploits_map:
            results["details"] = exploits_map[exploit]
        else:
            results["error"] = f"Unknown exploit: {exploit}. Available: {list(exploits_map.keys())}"

        return results


# Export for auto-loading
module = PrivescModule()