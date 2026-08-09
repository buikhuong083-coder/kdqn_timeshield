---
name: context:planning
description: "planning group entrypoint — plan-shape calibration, SIMPLE vs COMPLEX, example PRDs"
keywords: planning, plan, simple, complex, prd, calibration, generate-plan
related: [context:root]
date: 09-08-26
---

# Planning Context

This file is the canonical planning context entrypoint for KDQN Security.

Use it after `process/context/all-context.md` when the task needs plan-shape calibration,
planning conventions, or implementation-plan examples.

## Scope

This group covers:

- example plan shapes
- SIMPLE vs COMPLEX plan calibration
- durable planning references that should not stay at the `process/context/` root

It does not cover:

- active implementation plans
- feature reports
- backlog items

Those belong under `process/general-plans/` or `process/features/`.

## Read When

Read this entrypoint when:

- creating a new plan with `generate-plan`
- checking whether work should be `SIMPLE` or `COMPLEX`
- comparing an active plan against the repo's example plan shapes

## Project-Specific Planning Notes

- **No git, no CI.** Plans live under `process/general-plans/active/{slug}_{date}/` using the task-folder convention. There are no feature-scoped folders yet; use `process/general-plans/` unless a feature accumulates 5+ artifacts.
- **Small, focused repo.** A change typically touches 1–3 files in `lib/` plus one entry script. Most plans should be SIMPLE unless the work spans security-sensitive surfaces (config signing, ACL, Task Scheduler, firewall).
- **Security surfaces raise the bar.** Any change to `lib/config.py` (HMAC/ACL), `lib/crypto.py`, `lib/firewall.py`, `install.py`, or `uninstall.py` needs explicit reasoning about tamper-resistance and safe mode — treat these as higher-risk than a normal edit.
- **Top open issue to plan around:** `install.py` reports "Cài đặt hoàn tất" without verifying its own output (pythonw presence, task creation, config validation after write). See `process/context/all-context.md` → Known Pain Points.
- **Vietnamese-first.** Plans, reports, and code comments should match the codebase's Vietnamese-first convention for user-facing and log text.

## Quick Routing

- use `.claude/skills/vc-generate-plan/references/example-simple-prd.md` to calibrate a one-session plan
- use `.claude/skills/vc-generate-plan/references/example-complex-prd.md` to calibrate a complex or multi-phase plan

## Source Paths

- `.claude/skills/vc-generate-plan/references/example-simple-prd.md`
- `.claude/skills/vc-generate-plan/references/example-complex-prd.md`

## Update Triggers

Update this group when:

- the plan artifact contract changes
- `generate-plan` expects different plan sections or statuses
- the example plan shapes move, split, or become stale
- a project-specific planning note above becomes stale (e.g., a feature folder is created, or install-verification is resolved and a new top issue takes its place)
