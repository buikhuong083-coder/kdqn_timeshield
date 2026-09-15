# AGENTS.md

Repository instructions for KDQN TimeShield.

## Project context

Read `process/context/all-context.md` before substantial work. Route testing to `process/context/tests/all-tests.md` and planning to `process/context/planning/all-planning.md`.

This is a Windows 10/11 parental-control application written in Python 3.8+ with the standard library, Tkinter, ctypes, and Windows built-ins. It manages screen-time locking, process/firewall/hosts blocking, signed configuration, ACLs, UAC elevation, and PyInstaller/Inno Setup packaging.

The threat model assumes a child does not know the administrator/UAC password. Do not claim protection against an administrator with boot-media or reinstall access.

## Workflow ownership

- Superpowers is the official and only mandatory agent workflow for this repository.
- The former VibeCode kit is not part of this repository and must not be reintroduced.
- Repository process plans and reports are documentation, not runtime instructions. Any RIPER references are legacy and opt-in only.
- Agent-facing project-local skills, hooks, bootstrap guards, mode locks, statuslines, stop validators, and orchestrators must not override or compete with Superpowers.

## Project tooling surfaces

- Project skills: `.opencode/skills/*/SKILL.md`
- Project subagents: `.opencode/agents/*.md`
- Project config: `opencode.json`
- Shared context: `process/context/`

After the Superpowers workflow is established, use the smallest relevant project skill as an optional domain aid. Current project skills cover repository context, Windows/Python debugging, Windows security review, safe verification, packaging, and release review. Do not introduce browser, React, Node, Docker, or cloud-testing workflows unless the project actually gains that technology.

## Coding rules

- Do not add comments unless the user asks; preserve existing comments when editing nearby code.
- Keep runtime dependencies standard-library-only. Build-time PyInstaller/Inno dependencies belong only under `packaging/`.
- Preserve English user-facing text and existing defensive error-handling patterns.
- Use `common.run_cmd()` for external commands and do not log secrets.
- Do not mutate hosts, firewall rules, registry, ACLs, Task Scheduler, ProgramData, or workstation lock state during tests without explicit user approval.
- Keep source and frozen installation paths compatible.
- Make surgical changes; avoid unrelated refactors.

## Verification

For Python logic changes, run:

```powershell
python guard.py --selftest
python -c "import lib.crypto as c; c._selftest()"
```

Also run AST/import smoke checks for touched modules. For packaging changes, inspect `packaging/README.md` and use `packaging\build.ps1 -Clean` only when the required build tools are available and a build is requested. A successful build is not clean-VM runtime acceptance.

## Git safety

Do not commit, push, tag, create releases, or delete user files unless the user explicitly requests it. Before a requested commit, inspect status, diff, recent log, and staged paths. Never stage secrets, logs, local environments, build output, or temporary files.

## Process artifacts

Keep plans and durable project knowledge under `process/`. Do not recreate the removed Claude/Codex/RIPER harness. Superpowers owns the workflow; the project tooling surfaces above are optional domain guidance only.

## Repository context

The application source and packaging are authoritative. If context conflicts with code, verify the code first and update the smallest relevant context file after the behavior is settled.

## Process folders

- `process/context/` contains routing and project knowledge.
- `process/features/` contains feature-scoped plans and artifacts.
- `process/general-plans/` contains cross-cutting plans.

Keep new durable artifacts in the appropriate existing folder. Do not create new harness protocol trees.
