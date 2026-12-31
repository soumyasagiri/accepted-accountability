# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Experiments behind PAPER.md. Usage: python3 experiment.py"""

import json, random, statistics as st, time
from protocol import Key, Registry, Resource, delegate, request

rng = random.Random(7)


def exposure(trials=2000, lease=60, eps=5):
    """Attacker keeps the newest old lease and tries until refused. Clocks are wrong by up to eps seconds."""
    worst = []
    a = Key()
    for _ in range(trials):
        R = Registry("o", lease)
        R.enroll(a.id, "x")
        R.accept(a.id, "x", {"p": 1})
        er, ev = rng.uniform(-eps, eps), rng.uniform(-eps, eps)
        if _ < 2:
            er, ev = eps, -eps  # force the worst case too
        L = R.issue(a.id, 1000 + er)
        R.change_owner(a.id, "y")
        lo, hi = 0.0, lease + 4 * eps + 1
        f = (
            lambda d: Resource("o", R.key.id).check(
                L, [], [], request(a, "o", "p", 1, "n", 1000 + d + ev), 1000 + d + ev
            )
            == "ok"
        )
        assert not f(hi)
        while hi - lo > 0.01:
            m = (lo + hi) / 2
            lo, hi = (m, hi) if f(m) else (lo, m)
        worst.append(lo)
    return dict(
        trials=trials,
        lease=lease,
        clock_error=eps,
        bound=lease + 2 * eps,
        max=round(max(worst), 2),
        median=round(st.median(worst), 2),
        violations=sum(w > lease + 2 * eps for w in worst),
    )


def hidden(helpers=200, secret=40):
    """After a sale the new owner accepts the agent and is told about only some of its helpers."""
    out = {}
    for design in ("powers only", "restart everything", "manifest"):
        R = Registry("o")
        a = Key()
        R.enroll(a.id, "x")
        R.accept(a.id, "x", {"p": 1})
        e = R.epoch(a.id)
        ks = [Key() for _ in range(helpers)]
        ls = [delegate(a, k.id, {"p": 1}, {"o": e}, 9e9) for k in ks]
        R.change_owner(a.id, "y")
        R.accept(a.id, "y", {"p": 1}, ls[secret:] if design == "manifest" else [])
        V = Resource("o", R.key.id, skip=("undisclosed",) if design == "powers only" else ())
        L = R.issue(a.id, 0)
        r = [
            V.check(L, [l], [R.proof(a.id, l)], request(k, "o", "p", 1, "n", 0), 0) == "ok"
            for k, l in zip(ks, ls)
        ]
        out[design] = dict(
            hidden_working=f"{sum(r[:secret])}/{secret}",
            disclosed_working=f"{sum(r[secret:])}/{helpers - secret}",
        )
    return out


def speed():
    out = []
    for depth in (0, 1, 2, 4, 8):
        for size in (0, 1000):
            if size and not depth:
                continue
            R = Registry("o")
            a = Key()
            R.enroll(a.id, "x")
            R.accept(a.id, "x", {"p": 1})
            ks, ls = [a], []
            for _ in range(depth):
                k = Key()
                ls.append(delegate(ks[-1], k.id, {"p": 1}, {"o": R.epoch(a.id)}, 9e9))
                ks.append(k)
            if size:
                R.change_owner(a.id, "y")
                fill = [dict(body=dict(n=i)) for i in range(size - depth)]
                R.accept(a.id, "y", {"p": 1}, ls + fill)
            L, pf, V, ts = (
                R.issue(a.id, 0),
                [R.proof(a.id, l) if size else None for l in ls],
                Resource("o", R.key.id),
                [],
            )
            qs = [request(ks[-1], "o", "p", 1, i, 0) for i in range(400)]
            for q in qs:
                t = time.perf_counter()
                assert V.check(L, ls, pf, q, 0) == "ok"
                V.used.used.clear()
                ts.append((time.perf_counter() - t) * 1e3)
            out.append(
                dict(
                    helpers_deep=depth,
                    manifest=size,
                    ms_median=round(st.median(ts), 2),
                    bytes=len(json.dumps([L, ls, pf, qs[0]])),
                )
            )
    return out


def sale():
    out = []
    for n in (100, 1000, 10000):
        R = Registry("o")
        ids = [f"{i:064x}" for i in range(n)]
        for i in ids:
            R.enroll(i, "x")
            R.accept(i, "x", {"p": 1})
        t = time.perf_counter()
        R.change_of_control()
        dt = (time.perf_counter() - t) * 1e6
        out.append(
            dict(
                agents=n,
                microseconds=round(dt, 1),
                still_powered=sum(bool(R._now(i)["powers"]) for i in ids),
            )
        )
    return out


if __name__ == "__main__":
    res = dict(exposure=exposure(), hidden=hidden(), speed=speed(), sale=sale())
    json.dump(res, open("results.json", "w"), indent=1)
    print(json.dumps(res, indent=1))
