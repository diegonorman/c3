"""
Compile script for C2 agent.
Builds standalone binaries for Linux (ELF) and Windows (EXE) using PyInstaller.
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

# compile.py lives in <project>/agent; the project root is its parent.
PROJECT_ROOT = Path(__file__).parent.parent
AGENT_DIR = PROJECT_ROOT / "agent"
DIST_DIR = PROJECT_ROOT / "dist"
BUILD_DIR = PROJECT_ROOT / "build"
SPEC_DIR = PROJECT_ROOT / "spec"


def clean():
    """Clean build artifacts."""
    for d in [DIST_DIR, BUILD_DIR, SPEC_DIR]:
        if d.exists():
            shutil.rmtree(d)


def compile_agent(platform_name: str, onefile: bool = True, noconsole: bool = True):
    """Compile agent for a platform."""
    agent_main = AGENT_DIR / "main.py"

    # Platform-specific settings
    if platform_name == "linux":
        binary_name = f"c2-agent-linux-{os.uname().machine}"
        hidden_imports = [
            "cryptography", "asyncio",
            "agent.core.transport", "agent.core.crypto",
            "agent.core.beacon", "agent.core.fronting",
            "agent.modules", "agent.modules.base",
            "agent.modules._shared", "agent.modules.c2",
            "agent.modules.creddump", "agent.modules.exfil",
            "agent.modules.filebrowser", "agent.modules.inject",
            "agent.modules.keylogger", "agent.modules.lateral",
            "agent.modules.marketplace", "agent.modules.network",
            "agent.modules.persist", "agent.modules.pivot",
            "agent.modules.privilege", "agent.modules.process",
            "agent.modules.registry", "agent.modules.screenshot",
            "agent.modules.shellcode", "agent.modules.timestomp",
            "agent.modules.tunnel_audit", "agent.modules.wallet",
            "agent.modules.webcam", "agent.modules.clipboard",
            "agent.modules.wayland_capture",
        ]
        add_data = [
            (str(PROJECT_ROOT / "certs"), "certs"),
        ]
    elif platform_name == "windows":
        binary_name = "c2-agent-windows.exe"
        hidden_imports = [
            "cryptography", "asyncio",
            "agent.core.transport", "agent.core.crypto",
            "agent.core.beacon", "agent.core.fronting",
            "agent.modules", "agent.modules.base",
            "agent.modules._shared", "agent.modules.c2",
            "agent.modules.creddump", "agent.modules.exfil",
            "agent.modules.filebrowser", "agent.modules.inject",
            "agent.modules.keylogger", "agent.modules.lateral",
            "agent.modules.marketplace", "agent.modules.network",
            "agent.modules.persist", "agent.modules.pivot",
            "agent.modules.privilege", "agent.modules.process",
            "agent.modules.registry", "agent.modules.screenshot",
            "agent.modules.shellcode", "agent.modules.timestomp",
            "agent.modules.tunnel_audit", "agent.modules.wallet",
            "agent.modules.webcam", "agent.modules.clipboard",
            "ctypes", "wmi",
        ]
        add_data = [
            (str(PROJECT_ROOT / "certs"), "certs"),
        ]
    else:
        raise ValueError(f"Unknown platform: {platform_name}")

    # Build PyInstaller args
    args = [
        "pyinstaller",
        str(agent_main),
        "--name", binary_name,
        "--distpath", str(DIST_DIR / platform_name),
        "--workpath", str(BUILD_DIR / platform_name),
        "--specpath", str(SPEC_DIR / platform_name),
    ]

    if onefile:
        args.append("--onefile")
    if noconsole:
        args.append("--noconsole")

    # Hidden imports
    for imp in hidden_imports:
        args.extend(["--hidden-import", imp])

    # Add data files
    for src, dst in add_data:
        if Path(src).exists():
            args.extend(["--add-data", f"{src}{os.pathsep}{dst}"])

    # Strip and optimize
    args.extend(["--strip", "--optimize=2"])

    print(f"[+] Compiling {binary_name} for {platform_name}...")
    print(f"    Command: {' '.join(args)}")

    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[!] Build failed:\n{result.stderr}")
        return False

    binary_path = DIST_DIR / platform_name / binary_name
    if binary_path.exists():
        print(f"[+] Built: {binary_path}")
        print(f"    Size: {binary_path.stat().st_size / 1024 / 1024:.1f} MB")
        return True
    else:
        print(f"[!] Binary not found at {binary_path}")
        return False


def main():
    parser = argparse.ArgumentParser(description="Compile C2 agent binaries")
    parser.add_argument("--platform", choices=["linux", "windows", "all"], default="all",
                        help="Target platform")
    parser.add_argument("--clean", action="store_true", help="Clean before build")
    parser.add_argument("--no-onefile", action="store_true", help="Directory mode instead of single file")
    parser.add_argument("--console", action="store_true", help="Show console (debug)")

    args = parser.parse_args()

    if args.clean:
        clean()

    success = True
    if args.platform in ["linux", "all"]:
        success &= compile_agent("linux", onefile=not args.no_onefile, noconsole=not args.console)
    if args.platform in ["windows", "all"]:
        success &= compile_agent("windows", onefile=not args.no_onefile, noconsole=not args.console)

    if success:
        print("\n[+] All builds completed successfully")
        print(f"[+] Binaries in: {DIST_DIR}")
    else:
        print("\n[!] Some builds failed")
        sys.exit(1)


if __name__ == "__main__":
    main()
