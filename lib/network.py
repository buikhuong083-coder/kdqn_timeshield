# -*- coding: utf-8 -*-
"""Disable DNS-over-HTTPS system-wide so the hosts file takes effect.

DoH (DNS-over-HTTPS) in Chrome/Edge/Firefox/Opera is enabled by default,
bypassing the hosts file and system DNS. The registry policies below disable
DoH across all browsers, forcing use of system DNS → hosts file works.

Used by install.py (apply once) and guard.py (periodically re-assert).

winreg is imported lazily inside the functions (NOT at module top) so that
pure-logic selftests (guard.py --selftest) keep working on non-Windows
machines — winreg only exists on Windows.
"""

# Registry value type constants. Kept as literals (REG_SZ=1, REG_DWORD=4)
# instead of importing winreg at module load so this module stays importable
# on non-Windows machines for pure-logic selftests.
_REG_SZ = 1
_REG_DWORD = 4

_BROWSER_POLICIES = [
    # Chrome / Chromium
    (r"SOFTWARE\Policies\Google\Chrome",
     [("DnsOverHttpsMode", _REG_SZ, "off")]),
    # Microsoft Edge
    (r"SOFTWARE\Policies\Microsoft\Edge",
     [("DnsOverHttpsMode", _REG_SZ, "off")]),
    # Firefox
    (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
     [("Enabled", _REG_DWORD, 0)]),
    # Opera
    (r"SOFTWARE\Policies\Opera\Opera",
     [("DnsOverHttpsMode", _REG_SZ, "off")]),
    # Brave (M6): Brave is Chromium-based and common with kids; without a
    # policy entry it does its own DoH and bypasses the hosts block entirely.
    (r"SOFTWARE\Policies\BraveSoftware\Brave",
     [("DnsOverHttpsMode", _REG_SZ, "off")]),
]


def apply_doh_policies():
    """Apply DoH-disabling policies for all browsers (HKLM).

    Returns (ok, message). Writes to HKLM — requires admin rights.
    Existing values are updated; missing keys are created.
    """
    import winreg
    applied = 0
    errors = []
    for key_path, values in _BROWSER_POLICIES:
        try:
            key = winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                key_path,
                0,
                winreg.KEY_SET_VALUE,
            )
            for name, typ, val in values:
                winreg.SetValueEx(key, name, 0, typ, val)
                applied += 1
            winreg.CloseKey(key)
        except PermissionError:
            errors.append("{}: admin rights required".format(key_path))
        except Exception as e:
            errors.append("{}: {}".format(key_path, e))
    if errors:
        return False, "Applied {}/{} policies. Errors: {}".format(applied, len(_BROWSER_POLICIES), "; ".join(errors))
    return True, "DoH disabled on {} browsers".format(len(_BROWSER_POLICIES))


def remove_doh_policies():
    """Remove DoH-disabling policies (used during uninstall)."""
    import winreg
    for key_path, values in _BROWSER_POLICIES:
        try:
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                key_path,
                0,
                winreg.KEY_SET_VALUE,
            )
            for name, _, _ in values:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            winreg.CloseKey(key)
        except FileNotFoundError:
            pass
        except Exception:
            pass
