# -*- coding: utf-8 -*-
"""PyInstaller spec for KDQN-TimeShield-Installer (frozen installer bootstrap)."""
from pathlib import Path

# PyInstaller exec()s this spec, so __file__ does not exist; it injects
# SPECPATH (str) = the directory containing this spec file.
ROOT = Path(SPECPATH).parent

block_cipher = None

a = Analysis(
    [str(ROOT / 'packaging' / 'install_bootstrap.py')],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],  # lib/ is imported as Python modules, not copied as data
    hiddenimports=[
        # Standard library
        'tkinter',
        'tkinter.ttk',
        'tkinter.messagebox',
        # lib modules (evidence-based from source imports)
        'lib.blocklists',
        'lib.common',
        'lib.config',
        'lib.crypto',
        'lib.firewall',
        'lib.hosts',
        'lib.network',
        'lib.windows',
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
    name='KDQN-TimeShield-Installer',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,  # installer runs in console for password prompts
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='KDQN-TimeShield-Installer',
)
