#!/usr/bin/env python3
"""Claude Code PreToolUse hook. Blocks risky Bash commands by exiting with code 2.

It matches command text with regexes. It stops common mistakes, not a determined
bypass: keep sandboxing and code review in place.
"""
import json
import os
import re
import sys
import time

# (id, what it blocks, regex)
RULES = [
    ("rm", "Recursive delete", r"(?<!git )\brm\s+(?:-\S+\s+)*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?:\s|$)"),
    ("disk", "Raw disk writes", r"\bdd\b[^;&|]*\bof=/dev/|\bmkfs(?:\.\w+)?\b"),
    ("push", "Force push", r"\bgit\s+push\b[^;&|]*(?:--force(?:-with-lease)?\b|\s-f\b)"),
    ("reset", "git reset --hard", r"\bgit\s+reset\s+--hard\b"),
    ("clean", "git clean -f", r"\bgit\s+clean\b[^;&|]*\s-[a-zA-Z]*f"),
    ("discard", "Discard all working changes", r"\bgit\s+(?:checkout|restore)\s+(?:--\s+)?\.(?:\s|$)"),
    ("drop", "DROP TABLE / DROP DATABASE", r"(?i)\bdrop\s+(?:table|database)\b"),
    ("truncate", "TRUNCATE and unscoped DELETE", r"(?i)\btruncate\s+table\b|\bdelete\s+from\s+[\w.]+\s*(?:;|$|\x22|\x27)"),
    ("flush", "Redis FLUSHALL / FLUSHDB", r"(?i)\bflush(?:all|db)\b"),
    ("env", "Printing .env files and environment", r"\bprintenv\b|\b(?:cat|less|more|head|tail)\s+[^;&|]*\.env(?!\.(?:example|sample|template))\b"),
    ("keys", "SSH keys and cloud credentials", r"\b(?:cat|less|more|head|tail|cp|scp|base64)\s+[^;&|]*(?:\.ssh/id_\w+\b(?!\.pub)|\.aws/credentials|\.npmrc|\.netrc|\.pem)\b"),
    ("pipe", "curl or wget piped into a shell", r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
    ("upload", "Uploading local files with curl", r"\bcurl\b[^;&|]*(?:\s-d\s*@|\s-F\s*\S+=@|\s-T\s|--data(?:-binary|-raw)?(?:\s+|=)@|--form(?:\s+|=)\S+=@|--upload-file\b)"),
    ("publish", "Publishing packages", r"\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b"),
    ("tfdestroy", "Terraform destroy and auto-approve", r"\bterraform\s+(?:destroy\b|apply\b[^;&|]*-auto-approve\b)"),
    ("kube", "kubectl delete", r"\bkubectl\b[^;&|]*\sdelete(?:\s|$)"),
    ("seal", "Seal the hook and settings files", r"(?:>|\btee\b|\bsed\s+-i|\brm\b|\bmv\b|\bchmod\b|\btruncate\b)[^;&|]*\.claude/(?:hooks|settings)"),
]


def main():
    try:
        data = json.load(sys.stdin)
    except ValueError as err:
        print(f"guard.py: unreadable hook input ({err}). Blocking to be safe.", file=sys.stderr)
        return 2
    if not isinstance(data, dict):
        print("guard.py: unexpected hook input. Blocking to be safe.", file=sys.stderr)
        return 2
    command = (data.get("tool_input") or {}).get("command") or ""
    for rule_id, label, pattern in RULES:
        if re.search(pattern, command):
            print(
                f"Blocked by guard rule '{rule_id}' ({label}). Propose a safer step or ask the user.",
                file=sys.stderr,
            )
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
