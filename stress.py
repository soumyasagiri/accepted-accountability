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
    ("protocol.py", a, b)
    for a, b in [
        ('o["by"] in by', "True"),
        ('and o["by"] != holder', ""),
        ('and valid("order", order, o["by"])', ""),
        (
            '(o["org"], o["epoch"], o["actor"]) == (self.org, L["epoch"], holder)',
            'o["org"] == self.org and o["actor"] == holder',
        ),
        (
            '(o["org"], o["epoch"], o["actor"]) == (self.org, L["epoch"], holder)',
            'o["org"] == self.org and o["epoch"] == L["epoch"]',
        ),
        ('(o["power"], o["detail"]) == (q["power"], q.get("detail"))', 'o["power"] == q["power"]'),
        (
            '(o["power"], o["detail"]) == (q["power"], q.get("detail"))',
            'o["detail"] == q.get("detail")',
        ),
        ('and q["amount"] <= o["most"]', ""),
        ('and clock <= o["exp"] <= clock + MAX_ORDER', 'and clock <= o["exp"]'),
        ('and clock <= o["exp"] <= clock + MAX_ORDER', 'and o["exp"] <= clock + MAX_ORDER'),
        ('and p not in r["guard"]', ""),
        (
            '(replaced or b["epochs"].get(self.org) != L["epoch"])',
            'b["epochs"].get(self.org) != L["epoch"]',
        ),
        ('if now["epoch"] != L["epoch"]:', "if False:"),
        ('if q["amount"] > now["powers"].get(q["power"], -1):', "if False:"),
        ('was=r["was"] + [agent]', "was=[agent]"),
        ("new_key is not None and new_key in self.agents", "False"),
        ("return {k: l for k, l in found.items() if leaf(l) not in shown}", "return found"),
        ('q.get("to") != self.server', "False"),
        ('return "record unavailable"', 'return "ok"'),
        ("INSERT OR IGNORE", "INSERT OR REPLACE"),
        (
            "if not isinstance(path, list) or len(path) > MAX_PATH:",
            "if not isinstance(path, list):",
        ),
        ('if r["party"] is not None:', "if False:"),
    ]
] + [
    ("office.py", a, b)
    for a, b in [
        ('- {args.get("party")}', ""),
        ("< self.need", "< 1"),
        ('no(args["party"] not in signers, "the owner must sign")', ""),
        (
            'no(args["epoch"] != self.registry.epoch(args["agent"]), "the owner has changed since")',
            "",
        ),
        ('no(not abs(clock - cmd["time"]) <= self.window, "command is too old or too new")', ""),
        ('no(not self.used.add(once, clock, clock + 4 * self.window), "already used")', ""),
        ('no(cmd["org"] != self.registry.name, "wrong organization")', ""),
        ('no(True, "unknown action")', ""),
        ('if entry["previous"] != last:', "if False:"),
        (
            'no(action == "enroll" and args["agent"] in self.registry.agents, "already enrolled")',
            "",
        ),
    ]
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
