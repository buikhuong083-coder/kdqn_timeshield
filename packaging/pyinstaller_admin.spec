# -*- coding: utf-8 -*-
"""PyInstaller spec for KDQN-TimeShield-Admin (GUI)."""
from pathlib import Path

# Base directory of the project
# PyInstaller exec()s this spec, so __file__ does not exist; it injects
# SPECPATH (str) = the directory containing this spec file.
ROOT = Path(SPECPATH).parent

block_cipher = None

a = Analysis(
    [str(ROOT / 'guard_admin.py')],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],  # lib/ is imported as Python modules, not copied as data
    hiddenimports=[
        # GUI
        'tkinter',
        'tkinter.ttk',
        'tkinter.messagebox',
        # COM is optional; cscript fallback keeps the bundle dependency-free.
        # lib modules (evidence-based from source imports)
        'lib.blocklists',
        'lib.common',
        'lib.config',
        'lib.windows',
        'lib.crypto',
        'lib.firewall',
        'lib.hosts',
        'lib.network',
        'lib.verify',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='KDQN-TimeShield-Admin',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,  # --windowed: no console
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,  # optional: 'assets/icon.ico'
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='KDQN-TimeShield-Admin',
)
