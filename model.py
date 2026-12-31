#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Delegrant: a small implementation checked against a separately written rule.

Rule in plain words: when the party answerable for an agent changes, each power stops until the
new party accepts it, except powers on a short continuity list that expires.
Usage: python3 model.py [LENGTH]    Standard library only.
"""

import sys

POWERS = ("read", "pay")
GRACE = 2
EVENTS = (
    [("change", keep) for keep in ((), ("read",), ("read", "pay"))]
    + [(k, who, p) for k in ("accept", "decline") for who in (0, 1) for p in POWERS]
    + [("tick",)]
)


class Agent:
    """What a platform would run: it keeps only current state, never the history."""

    def __init__(self):
        self.party, self.live, self.left = 0, set(POWERS), {}

    def apply(self, e):
        if e[0] == "change":
            self.party ^= 1
            self.left = {p: GRACE for p in e[1] if self.may(p)}
            self.live = set()
        elif e[0] == "tick":
            self.left = {p: n - 1 for p, n in self.left.items() if n > 1}
        elif e[1] == self.party:
            self.left.pop(e[2], None)
            (self.live.add if e[0] == "accept" else self.live.discard)(e[2])

    def may(self, p):
        return p in self.live or p in self.left

    def copy(self):
        a = type(self)()
        a.party, a.live, a.left = self.party, set(self.live), dict(self.left)
        return a


class Inherits(Agent):
    """The common shortcut: the new party's name is filled in and every power carries on."""

    def apply(self, e):
        if e[0] == "change":
            self.party ^= 1
        else:
            super().apply(e)


def rule(trace, p):
    """The requirement, read from the full history with no use of the implementation's state."""
    last = max((i for i, e in enumerate(trace) if e[0] == "change"), default=-1)
    party = sum(e[0] == "change" for e in trace) % 2
    said = [
        e[0]
        for e in trace[last + 1 :]
        if e[0] in ("accept", "decline") and e[1] == party and e[2] == p
    ]
    if said:
        return said[-1] == "accept"
    if last < 0:
        return True
    ticks = sum(e[0] == "tick" for e in trace[last + 1 :])
    return (
        p in trace[last][1] and ticks < GRACE and rule(trace[:last], p)
    )  # continuity cannot revive a dead power


def explore(cls, length):
    """Every event sequence up to the given length. Returns (sequences, first mismatch or None)."""
    n, layer = 0, [((), cls())]
    for _ in range(length + 1):
        nxt = []
        for trace, a in layer:
            n += 1
            for p in POWERS:
                if a.may(p) != rule(trace, p):
                    return n, (trace, p, a.may(p))
            if len(trace) < length:
                for e in EVENTS:
                    b = a.copy()
                    b.apply(e)
                    nxt.append((trace + (e,), b))
        layer = nxt
    return n, None


if __name__ == "__main__":
    L = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    n, bad = explore(Agent, L)
    assert bad is None, bad
    print(f"PASS: implementation matches the rule on all {n:,} event sequences up to length {L}")
    n, bad = explore(Inherits, L)
    assert bad
    print(
        f"Shortcut fails after {len(bad[0])} event: {bad[0][0]}; agent may still '{bad[1]}' although nobody new accepted it"
    )
