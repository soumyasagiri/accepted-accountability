# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Two harder checks. Usage: python3 stress.py

1. Sends 400,000 randomly altered messages to a resource. None may be accepted.
2. Breaks the code on purpose, one defense at a time, and confirms that the test suite notices.
"""

import copy, os, random, shutil, subprocess, sys, tempfile
from protocol import Key, Registry, Resource, delegate, request

JUNK = [None, 1, -1, 10**400, 1e308, float("nan"), float("inf"), "", "x", "00", [], {}, [[]]]
JUNK += [{"d": 1}, True, b"x", "\ud800"]


def altered(count, others):
    """Alters one random value in a valid message. others = how many more helpers the owner was shown."""
    rng = random.Random(1)
    R, a, helper = Registry("d"), Key(), Key()
    R.enroll(a.id, "maya")
    R.accept(a.id, "maya", {"pay": 100})
    e = {"d": R.epoch(a.id)}
    link = delegate(a, helper.id, {"pay": 50}, e, 9e9)
    more = [delegate(a, Key().id, {"pay": 1}, e, 9e9) for _ in range(others)]
    R.change_owner(a.id, "sam")
    R.accept(a.id, "sam", {"pay": 80}, [link] + more)
    L, P = R.issue(a.id, 1000), R.proof(a.id, link)
    tried = accepted = 0
    while tried < count:
        good = [L, [link], [P], request(helper, "d", "pay", 10, tried, 1000)]
        bad, spots = copy.deepcopy(good), []

        def walk(x):
            for i in list(x) if isinstance(x, dict) else range(len(x)):
                spots.append((x, i))
                if isinstance(x[i], (dict, list)):
                    walk(x[i])

        walk(bad)
        x, i = rng.choice(spots)
        x[i] = copy.deepcopy(rng.choice(JUNK))
        if bad == good:
            continue  # the random value happened to equal the original
        tried += 1
        accepted += Resource("d", R.key.id).check(*bad, 1000) == "ok"
    return accepted


# file, original code, broken code
BREAKS = [
    ("protocol.py", 'o["by"] in by', "True"),
    ("protocol.py", 'and o["by"] != holder', ""),
    ("protocol.py", 'and valid("order", order, o["by"])', ""),
    (
        "protocol.py",
        '(o["org"], o["epoch"], o["actor"]) == (self.org, L["epoch"], holder)',
        'o["org"] == self.org and o["actor"] == holder',
    ),
    (
        "protocol.py",
        '(o["org"], o["epoch"], o["actor"]) == (self.org, L["epoch"], holder)',
        'o["org"] == self.org and o["epoch"] == L["epoch"]',
    ),
    (
        "protocol.py",
        '(o["power"], o["detail"]) == (q["power"], q.get("detail"))',
        'o["power"] == q["power"]',
    ),
    (
        "protocol.py",
        '(o["power"], o["detail"]) == (q["power"], q.get("detail"))',
        'o["detail"] == q.get("detail")',
    ),
    ("protocol.py", 'and q["amount"] <= o["most"]', ""),
    ("protocol.py", 'and clock <= o["exp"] <= clock + MAX_ORDER', 'and clock <= o["exp"]'),
    (
        "protocol.py",
        'and clock <= o["exp"] <= clock + MAX_ORDER',
        'and o["exp"] <= clock + MAX_ORDER',
    ),
    ("protocol.py", 'and p not in r["guard"]', ""),
    (
        "protocol.py",
        '(replaced or b["epochs"].get(self.org) != L["epoch"])',
        'b["epochs"].get(self.org) != L["epoch"]',
    ),
    ("protocol.py", 'if now["epoch"] != L["epoch"]:', "if False:"),
    ("protocol.py", 'if q["amount"] > now["powers"].get(q["power"], -1):', "if False:"),
    ("protocol.py", 'was=r["was"] + [agent]', "was=[agent]"),
    ("protocol.py", "new_key is not None and new_key in self.agents", "False"),
    (
        "protocol.py",
        "return {k: l for k, l in found.items() if leaf(l) not in shown}",
        "return found",
    ),
    ("protocol.py", 'q.get("to") != self.server', "False"),
    ("protocol.py", 'return "record unavailable"', 'return "ok"'),
    (
        "protocol.py",
        "if not isinstance(path, list) or len(path) > MAX_PATH:",
        "if not isinstance(path, list):",
    ),
    ("protocol.py", 'if r["party"] is not None:', "if False:"),
    ("office.py", '- {args.get("party")}', ""),
    ("office.py", "< self.need", "< 1"),
    ("office.py", 'no(args["party"] not in signers, "the owner must sign")', ""),
    (
        "office.py",
        'no(args["epoch"] != self.registry.epoch(args["agent"]), "the owner has changed since")',
        "",
    ),
    (
        "office.py",
        'no(not abs(clock - cmd["time"]) <= self.window, "command is too old or too new")',
        "",
    ),
    ("office.py", 'no(cmd["org"] != self.registry.name, "wrong organization")', ""),
    ("office.py", 'no(True, "unknown action")', ""),
    ("office.py", 'if entry["previous"] != last:', "if False:"),
    (
        "office.py",
        'no(action == "enroll" and args["agent"] in self.registry.agents, "already enrolled")',
        "",
    ),
    ("protocol.py", 'and filled(o["detail"])', ""),
    ("protocol.py", 'set(o) <= FIELDS["order"]', "True"),
    ("protocol.py", 'not known("request", q)', "False"),
    ("protocol.py", 'not known("lease", L)', "False"),
    ("protocol.py", 'not known("link", b)', "False"),
    ("protocol.py", 'first = L["was"][0] if L["was"] else L["agent"]', 'first = L["agent"]'),
    ("protocol.py", "if t > now - period]", "if t >= now - period]"),
    (
        "protocol.py",
        "for t, x in self.spent.get(key, []) if t > now - period",
        "for t, x in self.spent.get(key, [])",
    ),
    ("protocol.py", "if not sum(x for _, x in past) + amount <= most:", "if not amount <= most:"),
    ("protocol.py", "time <= ?", "time < ?"),
    (
        "protocol.py",
        "DELETE FROM spent WHERE key = ? AND time <= ?",
        "DELETE FROM spent WHERE key = ? AND time > ?",
    ),
    ("protocol.py", "fetchone()[0] + amount <= most", "fetchone()[0] <= most"),
    ("protocol.py", 'db.execute("COMMIT")', "pass"),
    ("protocol.py", "totals=dict(totals),  #", "totals={},  #"),
    (
        "protocol.py",
        "return bool(x) and all(map(filled, x.values() if isinstance(x, dict) else x))",
        "return bool(x)",
    ),
    ("protocol.py", "c.isprintable() and not c.isspace()", "not c.isspace()"),
    ("protocol.py", "if any(k in self.used for k in once):", "if False:"),
    (
        "protocol.py",
        'fetchone():\n                    return "replay"',
        'fetchone() and False:\n                    return "replay"',
    ),
    (
        "protocol.py",
        'once[used_key("order", self.org, o["by"], o["nonce"])] = o["exp"] + 4 * self.window',
        "pass",
    ),
    (
        "office.py",
        'no(self.used.use(clock, {once: clock + 4 * self.window}) != "ok", "already used")',
        "",
    ),
]


def missed():
    """Returns the breaks that no test noticed."""
    here, out = os.path.dirname(os.path.abspath(__file__)), []
    files = ("protocol.py", "office.py", "test_protocol.py", "test_controls.py")
    for name, old, new in BREAKS:
        with tempfile.TemporaryDirectory() as d:
            for f in files:
                shutil.copy(os.path.join(here, f), d)
            path = os.path.join(d, name)
            code = open(path).read()
            assert old in code, f"update BREAKS: {old}"
            new = new or ("pass" if old.startswith("no(") else "")
            open(path, "w").write(code.replace(old, new, 1))
            run = [sys.executable, "-m", "unittest", "test_protocol", "test_controls"]
            if subprocess.run(run, cwd=d, capture_output=True).returncode == 0:
                out.append((name, old))
    return out


if __name__ == "__main__":
    bad = altered(200000, 0) + altered(200000, 6)
    print(f"altered messages accepted: {bad} of 400,000")
    gaps = missed()
    print(f"deliberate breaks noticed: {len(BREAKS) - len(gaps)} of {len(BREAKS)}", *gaps, sep="\n")
    sys.exit(bool(bad or gaps))
