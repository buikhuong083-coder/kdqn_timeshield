---
name: context:planning
description: "planning group entrypoint — plan-shape calibration, security-sensitive change planning, and durable project plans"
keywords: planning, plan, simple, complex, security, packaging, release, generate-plan
related: []
date: 07-09-26
---

# Planning Context

Use this file after `process/context/all-context.md` when work needs a durable plan, scope calibration, or a security-sensitive implementation sequence.

## Scope

This group covers plan shape and durable planning conventions. Active plans live under `process/general-plans/` or the relevant `process/features/` folder; this entrypoint does not replace those plans.

## Decision rules

- Use a small focused plan for one or two source modules and one verification layer.
- Use a larger plan for changes spanning signed config/ACLs, elevation, Task Scheduler, firewall/hosts, packaging, recovery, or clean-VM acceptance.
- Include explicit non-mutation boundaries for Windows system state.
- Treat source mode, frozen packaged mode, and clean-VM runtime behavior as separate verification surfaces.
- Keep runtime dependencies standard-library-only; build-only dependencies belong under `packaging/`.

## Current project planning notes

- The current runtime uses one persistent SYSTEM Task Scheduler guard, a separate interactive overlay, an elevated Tkinter admin GUI, signed configuration, and Windows blocking adapters.
- Existing plans under `process/features/` and `process/general-plans/` are authoritative for their scoped work. Check their status before creating a duplicate plan.
- Packaging work requires both a successful build and clean-VM runtime evidence; neither substitutes for the other.

## Artifact conventions

- New cross-cutting plans go under `process/general-plans/active/`.
- Feature plans go under `process/features/{feature}/active/` when the feature has a durable cluster.
- Keep specs, plans, reports, and verification evidence together in the task folder.
