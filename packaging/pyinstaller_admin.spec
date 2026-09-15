# -*- coding: utf-8 -*-
"""PyInstaller spec for KDQN-TimeShield-Admin (GUI)."""
import os
import sys
from pathlib import Path

# Base directory of the project
# PyInstaller exec()s this spec, so __file__ does not exist; it injects
# SPECPATH (str) = the directory containing this spec file.
ROOT = Path(SPECPATH).parent

# This Python installation has usable Tk files, but Tcl initialization fails
# during PyInstaller's isolated discovery step. Collect the runtime explicitly.
PYTHON_ROOT = Path(sys.base_prefix)
TK_DLL_DIR = PYTHON_ROOT / 'DLLs'
TK_BINARIES = [
    (str(TK_DLL_DIR / name), '.')
    for name in ('_tkinter.pyd', 'tcl86t.dll', 'tk86t.dll')
    if (TK_DLL_DIR / name).is_file()
]
TK_DATAS = []
for source_root, destination_root in (
    (PYTHON_ROOT / 'tcl' / 'tcl8.6', '_tcl_data'),
    (PYTHON_ROOT / 'tcl' / 'tk8.6', '_tk_data'),
):
    if source_root.is_dir():
        for source_path in source_root.rglob('*'):
            if source_path.is_file():
                relative_parent = source_path.relative_to(source_root).parent
                destination = Path(destination_root) / relative_parent
                TK_DATAS.append((str(source_path), os.fspath(destination)))

block_cipher = None

a = Analysis(
    [str(ROOT / 'guard_admin.py')],
    pathex=[str(ROOT)],
    binaries=TK_BINARIES,
    datas=TK_DATAS,  # Tcl/Tk data is required at runtime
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
        'lib.tasks',
    ],
    hookspath=[str(ROOT / 'packaging' / 'pyinstaller_hooks')],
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
