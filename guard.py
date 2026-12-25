#!/usr/bin/env python3
import json, re, sys

RULES = [
    ("rm", r"(?<!git )\brm\s+(?:-\S+\s+)*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?:\s|$)"),
    ("push", r"\bgit\s+push\b[^;&|]*(?:--force(?:-with-lease)?\b|\s-f\b)"),
    ("reset", r"\bgit\s+reset\s+--hard\b"),
    ("pipe", r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
    ("drop", r"(?i)\bdrop\s+(?:table|database)\b"),
    ("env", r"\bprintenv\b|\b(?:cat|less|more|head|tail)\s+[^;&|]*\.env\b"),
]

data = json.load(sys.stdin)
command = (data.get("tool_input") or {}).get("command", "")
for name, pattern in RULES:
    if re.search(pattern, command):
        print(f"Blocked by guard rule '{name}'. Propose a safer step or ask the user.", file=sys.stderr)
        sys.exit(2)
sys.exit(0)
