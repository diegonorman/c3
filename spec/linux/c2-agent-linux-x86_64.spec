# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['/home/norman/Documents/SEMEQ/c2/agent/main.py'],
    pathex=[],
    binaries=[],
    datas=[('/home/norman/Documents/SEMEQ/c2/certs', 'certs')],
    hiddenimports=['cryptography', 'asyncio', 'agent.core.transport', 'agent.core.crypto', 'agent.core.beacon', 'agent.core.fronting', 'agent.modules', 'agent.modules.base', 'agent.modules._shared', 'agent.modules.c2', 'agent.modules.creddump', 'agent.modules.exfil', 'agent.modules.filebrowser', 'agent.modules.inject', 'agent.modules.keylogger', 'agent.modules.lateral', 'agent.modules.marketplace', 'agent.modules.network', 'agent.modules.persist', 'agent.modules.pivot', 'agent.modules.privilege', 'agent.modules.process', 'agent.modules.registry', 'agent.modules.screenshot', 'agent.modules.shellcode', 'agent.modules.timestomp', 'agent.modules.tunnel_audit', 'agent.modules.wallet', 'agent.modules.webcam', 'agent.modules.clipboard', 'agent.modules.wayland_capture'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=2,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [('O', None, 'OPTION'), ('O', None, 'OPTION')],
    name='c2-agent-linux-x86_64',
    debug=False,
    bootloader_ignore_signals=False,
    strip=True,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
