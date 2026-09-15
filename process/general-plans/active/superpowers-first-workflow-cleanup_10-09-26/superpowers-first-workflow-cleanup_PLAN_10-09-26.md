---
name: superpowers-first-workflow-cleanup
description: "Audit and cleanup plan for removing repository-local VibeCode workflow residue while preserving Superpowers and existing worktree changes"
date: 10-09-26
---

# Superpowers-first Workflow Cleanup

## Goal

Make Superpowers the only mandatory agent workflow for this repository. Remove repository-local VibeCode residue and stale runtime references without changing global skills/plugins, application code, or any existing working-tree changes.

## Baseline findings

- No repository-local `.claude/`, `.codex/`, `.agents/`, `.clinerules`, `hooks.json`, VibeCode backup, manifest, catalog, or VibeCode gitlink is present.
- The current worktree already contains user changes and untracked files; all must remain intact.
- `.gitignore` still contains VibeCode-specific ignore patterns.
- `AGENTS.md` names OpenCode as the only active agent configuration, which conflicts with Superpowers workflow ownership.
- `process/context/all-context.md` references removed `audit-context` and `discover-context.mjs` tooling.
- RIPER references occur in historical/feature process documents and need an explicit legacy/opt-in boundary.
- `.opencode/` contains Windows/domain skills and subagents only; no competing VibeCode workflow is present.

## Change set

1. Remove stale legacy-harness ignore entries from `.gitignore`; preserve all other existing ignore rules and working-tree edits.
2. Update `AGENTS.md` to state that Superpowers owns the mandatory workflow and that `.opencode/` skills/agents are optional domain aids that cannot impose a competing protocol or hooks.
3. Update `process/context/all-context.md` to remove broken references to deleted harness tooling and state that process documents are non-runtime records; keep application architecture and routing information intact.
4. Mark the two live RIPER references as legacy/opt-in documentation, not runtime instructions.
5. Remove the remaining VibeCode-only generated review/harness artifacts after resolving their paths inside the workspace.
6. Leave the global Codex/Claude configuration, Superpowers plugin bundle, global skills, and all existing source/test/packaging changes untouched.

## Verification

- Confirm no project-local VibeCode hooks/config/gitlink/backup/catalog remains.
- Confirm no project-local broken references to `.clinerules`, `.claude/skills/vc-*`, `.codex/hooks`, VibeCode agents, or removed harness tooling remain outside explicitly historical records.
- Run `git diff --check`.
- Parse remaining JSON/TOML files without mutating system state.
- Confirm the global Codex config and installed Superpowers bundle remain present; do not edit global files.
- Report hard conflicts removed separately from soft, manual skill overlaps.
