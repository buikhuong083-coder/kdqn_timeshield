---
name: release-review
description: Review a KDQN TimeShield release for code, tests, packaging, security evidence, secrets, and clean-VM readiness.
compatibility: opencode
metadata:
  scope: release
  platform: windows
---

Before a release:
1. Inspect `git status`, the complete diff, recent commits, and the tag target.
2. Run `python guard.py --selftest` and the crypto selftest through the project root.
3. Run safe import/AST checks and the relevant test suite.
4. Verify the packaged build and CI artifact separately from runtime evidence.
5. Check that no `secret.key`, `admin.hash`, config, logs, `.venv`, temporary build output, or credentials are staged.
6. Require clean-VM evidence for install, start, timer expiry, block enforcement, reset/pause, reboot behavior, and uninstall cleanup.
7. Report known gaps honestly; do not equate a passing build with a working parental-control installation.

Do not push, tag, create a release, or delete artifacts unless the user explicitly requests that action.
