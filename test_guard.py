"""Runs the committed guard.py (the 'Recommended' preset) against cases.json.

cases.json is written by `node check.js` from the same rule list the web page uses:
- block: examples of every rule in the Recommended preset
- allow: harmless commands, plus examples of rules the preset leaves off
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
GUARD = HERE / "guard.py"
CASES = json.loads((HERE / "cases.json").read_text())


def run(command: str) -> int:
    payload = json.dumps({"tool_input": {"command": command}})
    return subprocess.run([sys.executable, str(GUARD)], input=payload, text=True, capture_output=True).returncode


def main() -> int:
    failures = [c for c in CASES["block"] if run(c) != 2] + [c for c in CASES["allow"] if run(c) != 0]
    for c in failures:
        print("WRONG:", c)
    total = len(CASES["block"]) + len(CASES["allow"])
    print(f"test_guard.py: {total - len(failures)} of {total} cases correct")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
