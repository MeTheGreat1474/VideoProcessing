# AGENTS.md

Guidance for AI coding agents working in the VideoProcessing project.

## Project rules

- Read `README.md` before making changes, and keep the folder layout described there.
- Keep reusable code in `src/videoprocessing/`, runnable entry points in `scripts/`, generated artifacts in `outputs/`, and tests in `tests/`.
- Do not edit files in `data/raw/`. Never commit secrets, large media files, or datasets.
- Do not introduce a language, framework, or dependency unless the task needs it.

## Skill: Remove Code Comments

**Trigger:** Use this skill when the user asks to remove, strip, delete, or clean up comments in code. Do not strip comments during unrelated edits unless the user explicitly asks.

**Full skill instructions:** `.agents/skills/remove-code-comments/SKILL.md`

**Required behavior:**

1. Work only on the files or code ranges the user requested. If the scope is unclear, confirm it before deleting anything.
2. Remove ordinary inline, block, and end-of-line comments, including commented-out code. Do not change the surrounding code or program behavior.
3. Preserve functional or legal comments by default: shebang lines, encoding declarations, license and copyright headers, and tool directives that affect builds, linting, typing, or runtime (for example `// @ts-check`, `# type: ignore`, `# noqa`, `/* eslint-disable */`, `//go:build`, `#pragma`). Remove these only when the user explicitly includes them in scope.
4. Do not remove docstrings or other string literals. Do not treat comment markers inside strings, regular expressions, URLs, or templates as comments.
5. Use language-aware parsing or a reliable editor tool where possible. Do not blindly search and replace comment markers.
6. Keep the change focused. Do not reformat unrelated code or rename anything. If removing a comment leaves a stray empty line or dangling separator, clean up only what the removal requires.
7. After editing, run the relevant formatter, syntax checks, linters, and tests when available. Inspect the diff for accidental changes.
8. Report which files changed, which checks ran, and any comments intentionally preserved. If no checks are available, say so.
