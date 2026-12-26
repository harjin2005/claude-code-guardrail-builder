# Claude Code guardrail builder

Pick what AI coding agents must never run. Get four things, all generated from one rule list:

| Output | What it is |
|---|---|
| `settings.json` | `permissions.deny` entries plus the `PreToolUse` hook registration |
| `guard.py` | the hook: reads each Bash command, exits 2 to block, explains why to the agent |
| `install.sh` | writes both files. Never overwrites an existing `settings.json` |
| `policy.md` | the same selection in plain English, for a handbook or a review |

Live: https://harjin2005.github.io/claude-code-guardrail-builder/ (static, nothing leaves the browser)

## What is in it
- 21 rules in 7 categories (files, git, databases, secrets, network, infrastructure, self-protection), each with a severity and with commands it must block and commands it must allow.
- Presets (Essential, Recommended, Strict), project or global install, optional audit log of blocked attempts.
- A live command tester that uses exactly the rules you switched on.
- Custom rules, rejected if they match everything or match harmless commands (`ls -la`, `git status`).
- Share link: the whole selection lives in the URL hash.

## Design decisions
- **Two layers.** `permissions.deny` matches command prefixes, so `rm -fr` or a chained command can slip past. The hook matches the whole command text.
- **Fails closed.** If the hook cannot parse its input it exits 2. A broken guard stops work instead of allowing everything.
- **Examples are the spec.** Every rule carries block and allow examples. `git rm -r --cached`, `cat .env.example`, `git clean -n`, `kubectl describe pod delete-me` must pass.
- **Install is non-destructive.** If `settings.json` exists, the installer writes `settings.guard.json` beside it and tells you to merge.

## Verified
`node check.js` (458 checks, 0 failures):
- every example, through the page's JS matcher and through the generated Python hook, with identical verdicts
- settings.json is valid and scoped (project vs `~/.claude`)
- fail-closed on bad input, audit log content, log write failure still blocks
- `install.sh` run in a temp dir, including the existing-settings path
- custom rule validation

Also run for real, against Claude Code 2.1.311 in a throwaway directory: `rm -fr` was blocked by the hook, a plain `rm` ran, `git push --force` was blocked, an `Edit` of `guard.py` was refused by the deny rule, a shell append to it was blocked by the seal rule, and the audit log recorded the block.

The page's self-test (`?selftest`) passes in headless Chrome: 102 of 102.

## Limits
Regex matching stops common mistakes, not a determined bypass (encoded commands, a script that runs the blocked command, a path built at runtime). It watches Bash only: file edits, MCP tools and network egress need their own controls. Use it in front of a sandbox, least-privilege credentials and code review, not instead of them.

Claude Code ignores `Write(...)` deny rules; `Edit(...)` covers all file-editing tools, so the generated settings use `Edit` only.
