# Claude Code guardrail builder

A one-page static tool. Tick the commands you never want Claude Code to run, and copy two files: a `settings.json` block and a `PreToolUse` hook (`guard.py`) that blocks them.

Open `index.html`, or use the GitHub Pages link on the repo.

## Why this, for the ctaio.dev audience
Senior engineers running agents on real repos need guardrails they can read in a minute and trust. This gives them a starting point, not a framework.

## Design decisions
- **Two layers.** `permissions.deny` rules match command prefixes, so `rm -fr` or a chained command can slip past. The hook matches the full command text with regexes and blocks with exit code 2.
- **The hook explains itself.** It prints why it blocked to stderr, so the agent can propose a safer step instead of retrying.
- **Sealed hook file.** The generated deny rules stop the agent editing `.claude/hooks/**`, so it cannot rewrite its own guard.
- **No false positives on common safe commands.** `git rm -r --cached` and plain `rm file.txt` pass (see tests).
- **Static and local.** No server, no dependencies, nothing leaves the browser.

## Tested
`python3 test_guard.py` runs 18 cases (12 must be blocked, 6 must pass).

## Limits
Regex matching stops common mistakes, not a determined bypass. Use it next to sandboxing and code review, not instead of them.
