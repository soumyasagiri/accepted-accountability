# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Checks wire.py against every case in vectors.json. Usage: python3 run_vectors.py"""

import json, os, sys
from wire import check

bad = 0
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json")) as f:
    cases = json.load(f)
for v in cases:
    used, spent, right = {}, {}, True
    for s in v["steps"]:
        got = check(s["request"], v["config"], s["now"], used, spent, s.get("status_token"))
        if got != (s["expect"]["status"], s["expect"]["reason"]):
            right = False
            print("FAIL", v["id"], "wanted", s["expect"], "got", got)
    bad += not right
print(f"python: {len(cases) - bad} of {len(cases)} cases passed")
sys.exit(bool(bad))
