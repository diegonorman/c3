#!/usr/bin/env python3
"""
Module: System Enumeration
MITRE: T1082 (System Information Discovery), T1057 (Process Discovery), T1016 (System Network Configuration Discovery)
"""
import platform
import os
import subprocess
import json
import pwd
import grp
import socket
import psutil
from typing import Dict, Any, List

from agent_base import Module, ModuleResult


class SystemEnumModule(Module):
    name = "sysenum"
    description = "System enumeration: OS, users, network, processes, services"
    mitre_techniques = ["T1082", "T1057", "T1016", "T1033", "T1007"]
    requires_admin = False
    platform = ["linux", "windows"]

    async def run(self, agent, params: Dict[str, Any] = None) -> ModuleResult:
        params = params or {}
        results = {}

        try:
            # Basic system info
            results["system"] = {
                "platform": platform.system(),
                "platform_release": platform.release(),
                "platform_version": platform.version(),
                "architecture": platform.machine(),
                "hostname": platform.node(),
                "processor": platform.processor(),
                "python_version": platform.python_version(),
            }

            # Current user
            try:
                results["current_user"] = os.getlogin()
            except Exception:
                results["current_user"] = os.environ.get("USER", "unknown")

            # User info (Linux)
            if platform.system().lower() == "linux":
                results["users"] = []
                for user in pwd.getpwall():
                    results["users"].append({
                        "username": user.pw_name,
                        "uid": user.pw_uid,
                        "gid": user.pw_gid,
                        "home": user.pw_dir,
                        "shell": user.pw_shell,
                    })

                results["groups"] = []
                for group in grp.getgrall():
                    results["groups"].append({
                        "name": group.gr_name,
                        "gid": group.gr_gid,
                        "members": group.gr_mem,
                    })

                # Network info
                results["network"] = {}
                try:
                    # Interfaces
                    interfaces = psutil.net_if_addrs()
                    results["network"]["interfaces"] = {}
                    for iface, addrs in interfaces.items():
                        results["network"]["interfaces"][iface] = []
                        for addr in addrs:
                            results["network"]["interfaces"][iface].append({
                                "family": str(addr.family),
                                "address": addr.address,
                                "netmask": addr.netmask,
                                "broadcast": addr.broadcast,
                            })

                    # Connections
                    conns = psutil.net_connections(kind="inet")
                    results["network"]["connections"] = []
                    for conn in conns[:50]:  # Limit
                        results["network"]["connections"].append({
                            "fd": conn.fd,
                            "family": str(conn.family),
                            "type": str(conn.type),
                            "laddr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                            "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                            "status": conn.status,
                            "pid": conn.pid,
                        })

                    # Routing table
                    results["network"]["routes"] = self._get_routes_linux()

                except Exception as e:
                    results["network"]["error"] = str(e)

            # Processes
            results["processes"] = []
            try:
                for proc in psutil.process_iter(['pid', 'ppid', 'name', 'username', 'cmdline', 'cpu_percent', 'memory_percent']):
                    try:
                        info = proc.info
                        if info['cmdline']:
                            info['cmdline'] = ' '.join(info['cmdline'])
                        results["processes"].append(info)
                    except Exception:
                        pass
                    if len(results["processes"]) >= 100:
                        break
            except Exception as e:
                results["processes_error"] = str(e)

            # Services (Linux systemd)
            if platform.system().lower() == "linux":
                results["services"] = []
                try:
                    output = subprocess.check_output(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend"], stderr=subprocess.DEVNULL, text=True)
                    for line in output.strip().split('\n')[:50]:
                        parts = line.split()
                        if len(parts) >= 4:
                            results["services"].append({
                                "unit": parts[0],
                                "load": parts[1],
                                "active": parts[2],
                                "sub": parts[3],
                                "description": ' '.join(parts[4:]) if len(parts) > 4 else "",
                            })
                except Exception:
                    pass

            # Disk usage
            results["disk"] = []
            try:
                for part in psutil.disk_partitions():
                    try:
                        usage = psutil.disk_usage(part.mountpoint)
                        results["disk"].append({
                            "device": part.device,
                            "mountpoint": part.mountpoint,
                            "fstype": part.fstype,
                            "total": usage.total,
                            "used": usage.used,
                            "free": usage.free,
                            "percent": usage.percent,
                        })
                    except Exception:
                        pass
            except Exception as e:
                results["disk_error"] = str(e)

            # Memory
            try:
                mem = psutil.virtual_memory()
                swap = psutil.swap_memory()
                results["memory"] = {
                    "total": mem.total,
                    "available": mem.available,
                    "used": mem.used,
                    "percent": mem.percent,
                    "swap_total": swap.total,
                    "swap_used": swap.used,
                    "swap_percent": swap.percent,
                }
            except Exception as e:
                results["memory_error"] = str(e)

            # Environment variables (filtered)
            results["env"] = {k: v for k, v in os.environ.items() if not any(s in k.lower() for s in ["key", "secret", "password", "token", "auth"])}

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

    def _get_routes_linux(self) -> List[Dict[str, str]]:
        """Parse /proc/net/route for routing table."""
        routes = []
        try:
            with open("/proc/net/route", "r") as f:
                next(f)  # Skip header
                for line in f:
                    parts = line.strip().split()
                    if len(parts) >= 11:
                        routes.append({
                            "interface": parts[0],
                            "destination": parts[1],
                            "gateway": parts[2],
                            "flags": parts[3],
                            "refcnt": parts[4],
                            "use": parts[5],
                            "metric": parts[6],
                            "mask": parts[7],
                            "mtu": parts[8],
                            "window": parts[9],
                            "irtt": parts[10],
                        })
        except Exception:
            pass
        return routes


# Export for auto-loading
module = SystemEnumModule()