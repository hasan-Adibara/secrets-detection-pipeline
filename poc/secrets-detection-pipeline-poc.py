#!/usr/bin/env python3
# LAB-ONLY: scans fixture files you write yourself (in the lab). No network,
# no live repos -- this is the detection and revocation-SLA half of a secrets
# pipeline, the part that decides whether a finding becomes a dead credential.
#
# What it proves: exact-match detection plus entropy scoring is a few dozen
# lines, and every finding's clock starts at detection, not at triage. The
# script classifies matches by rule, scores candidates that lack an exact
# pattern, and prints the revocation deadline each finding carries.
#
# Expected output shape:
#   [exact ] aws-access-key  fixture/app.py:12  AKIA...  -> revoke < 1h
#   [exact ] slack-token     fixture/app.py:27  xoxb-... -> revoke < 1h
#   [entropy] fixture/config.py:5  shannon 4.83 over 43 chars -> manual review
#   [summary] 2 files: 2 exact, 1 entropy candidate, oldest finding 0h old

import math
import os
import re
import sys

# Exact rules first: provider prefixes are cheap and nearly noiseless.
EXACT_RULES = [
    ("aws-access-key", re.compile(r"A[KIA]IA[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("github-token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,40}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
]
# Candidate rule: long high-entropy strings worth a human look.
ENTROPY_MIN = 4.5
MIN_LEN = 30
REVOKE_HOURS = 1


def shannon(s):
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(s)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def scan_file(path):
    exact, entropy = [], []
    with open(path, encoding="ascii") as fh:
        for lineno, line in enumerate(fh, 1):
            for rule, rx in EXACT_RULES:
                m = rx.search(line)
                if m:
                    exact.append((rule, path, lineno, m.group(0)[:16]))
            for tok in re.findall(r"[A-Za-z0-9+/=_-]{%d,}" % MIN_LEN, line):
                h = shannon(tok)
                if h >= ENTROPY_MIN and not any(
                        rx.search(tok) for _, rx in EXACT_RULES):
                    entropy.append((path, lineno, round(h, 2), len(tok)))
    return exact, entropy


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "fixture"
    exact_total, entropy_total = 0, 0
    files = 0
    for dirpath, _dirs, names in os.walk(root):
        for name in sorted(names):
            if not name.endswith((".py", ".cfg", ".txt", ".json")):
                continue
            files += 1
            exact, entropy = scan_file(os.path.join(dirpath, name))
            for rule, path, lineno, sample in exact:
                exact_total += 1
                print("[exact ] %-15s %s:%d  %s...  -> revoke < %dh"
                      % (rule, path, lineno, sample, REVOKE_HOURS))
            for path, lineno, h, length in entropy:
                entropy_total += 1
                print("[entropy] %s:%d  shannon %s over %d chars"
                      " -> manual review" % (path, lineno, h, length))
    print("[summary] %d files: %d exact, %d entropy candidate(s),"
          " clock starts at detection" % (files, exact_total, entropy_total))
    return 1 if exact_total else 0


if __name__ == "__main__":
    sys.exit(main())
