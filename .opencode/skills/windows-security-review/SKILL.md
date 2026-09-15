---
name: windows-security-review
description: Review KDQN TimeShield security boundaries, tamper resistance, ACLs, elevation, hosts, firewall, registry, secrets, and packaged installation.
compatibility: opencode
metadata:
  scope: security
  platform: windows
---

Review against the actual threat model: a ten-year-old child may share the parent's account but does not know the UAC/admin password; a capable administrator or boot-media user cannot be stopped by desktop software.

Check:
- UAC/elevation boundaries and whether non-elevated users can bypass them.
- HMAC configuration integrity, PBKDF2 password storage, ACL restoration, atomic writes, and secret cleanup.
- Guard lifecycle, stale PID handling, crash behavior, clock rollback, standby/wake behavior, and lock-on-expiry.
- Process blocking versus rename bypass, path-based firewall rules, hosts enforcement, DNS-over-HTTPS policy, and safe cleanup.
- HKLM policies and whether clean exit, reset, pause, uninstall, and failure paths restore state correctly.
- Source and frozen/PyInstaller paths separately.

Every finding must include severity, concrete child/user scenario, evidence with file and line, impact, and the smallest practical remedy. Distinguish a real limitation from a bug. Do not auto-fix security findings or execute destructive Windows commands without explicit approval.
