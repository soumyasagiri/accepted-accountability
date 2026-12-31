# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Delegrant protocol: reference implementation. Research code, not for production.

A resource checks a request offline using one public key per organization and its own clock:
  Lease   signed by the resource's own organization: root agent, epoch, accepted powers, manifest root, expiry
  Links   parent agent -> child agent, each only able to narrow powers, stamped with the epoch they were made in
  Proof   for every link older than the current epoch, evidence that the new owner was shown it and kept it
  Holder  signature by the acting agent over the exact request
  Order   for guarded powers only: single-use approval signed by a person or service the owner named
"""

import hashlib, json, secrets, sqlite3, threading
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey as Priv,
    Ed25519PublicKey as Pub,
)

MAX_LINKS, MAX_PATH = 32, 64  # bound the work a single request can cause
MAX_ORDER = 86400  # longest life of an order, in seconds
MAX_FOUND = 10000  # most undisclosed helpers to report

# A message with any other field is refused: a check cannot protect a field that it does not know about.
FIELDS = {
    k: set(v.split())
    for k, v in dict(
        lease="org agent epoch powers manifest guard live totals was nbf exp",
        link="parent child powers epochs exp",
        request="org power amount nonce time to detail",
        order="org epoch actor power most exp detail by nonce",
    ).items()
}


def enc(kind, body):
    # kind separates message types; NaN and infinity are refused because every comparison with NaN is false
    return json.dumps([kind, body], sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def H(b):
    return hashlib.sha256(b).digest()


class Key:
    def __init__(self):
        self._k = Priv.generate()
        self.id = self._k.public_key().public_bytes_raw().hex()

    def sign(self, kind, body):
        return {"body": body, "sig": self._k.sign(enc(kind, body)).hex()}


def valid(kind, msg, signer):
    try:
        Pub.from_public_bytes(bytes.fromhex(signer)).verify(
            bytes.fromhex(msg["sig"]), enc(kind, msg["body"])
        )
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError, RecursionError):
        return False


# Merkle tree with separate leaf and node prefixes, so a node can never be passed off as a leaf
def leaf(link):
    return H(b"\0" + enc("link", link["body"]))


def node(a, b):
    return H(b"\1" + a + b)


def tree(leaves):
    rows = [sorted(set(leaves))]
    while len(rows[-1]) > 1:
        r = rows[-1]
        rows.append([node(r[i], r[i + 1]) if i + 1 < len(r) else r[i] for i in range(0, len(r), 2)])
    return rows


def root(rows):
    return rows[-1][0].hex() if rows[0] else ""


def prove(rows, x):
    if x not in rows[0]:
        return None
    i, path = rows[0].index(x), []
    for r in rows[:-1]:
        j = i ^ 1
        if j < len(r):
            path.append(["L" if j < i else "R", r[j].hex()])
        i //= 2
    return path


def included(x, path, want):
    if not isinstance(path, list) or len(path) > MAX_PATH:
        return False
    for side, h in path:
        if side not in ("L", "R"):
            return False
        x = node(bytes.fromhex(h), x) if side == "L" else node(x, bytes.fromhex(h))
    return want != "" and x.hex() == want


def fresh():
    return secrets.token_hex(
        16
    )  # epochs are random, so nobody can prepare links for a future owner


class Registry:
    """One per organization. Holds who answers for each agent and what they accepted."""

    def __init__(self, name, lease=60):
        self.name, self.key, self.lease, self.org_epoch, self.keep, self.agents = (
            name,
            Key(),
            lease,
            fresh(),
            {},
            {},
        )

    def _start(self, a, party, keep, org, was=(), live=(), totals=()):
        """keep = (powers, disclosed links, until): the continuity list."""
        powers, links, until = keep or ({}, (), 0)
        self.agents[a] = dict(
            party=party,
            epoch=fresh(),
            org=org,
            powers=dict(powers),
            rows=tree([leaf(l) for l in links]),
            until=until,
            guard={},  # power -> keys that may order its use
            live=list(live),  # powers that need an online check
            totals=dict(totals),  # power -> [most, seconds], counted over every helper
            was=list(was),  # earlier keys of this agent, replaced since
        )

    def _now(self, a):  # an organization-wide change makes every record stale at once
        r = self.agents[a]
        if r["org"] != self.org_epoch:
            self._start(
                a,
                None,
                self._within(r, self.keep.get(a)),
                self.org_epoch,
                r["was"],
                r["live"],
                r["totals"],
            )
        return self.agents[a]

    @staticmethod
    def _within(
        r, keep
    ):  # continuity keeps only live, unguarded powers: the old owner cannot order
        return keep and (
            {
                p: min(c, r["powers"][p])
                for p, c in keep[0].items()
                if p in r["powers"] and p not in r["guard"]
            },
            keep[1],
            min(keep[2], r["until"]),
        )

    def enroll(self, agent, party):
        self._start(agent, party, None, self.org_epoch)

    def change_owner(self, agent, party, keep=None):
        r = self._now(agent)
        self._start(
            agent, party, self._within(r, keep), self.org_epoch, r["was"], r["live"], r["totals"]
        )

    def change_of_control(self, keep=None):
        self.org_epoch, self.keep = fresh(), keep or {}  # one write, however many agents exist

    def assign(self, agent, party):
        r = self._now(agent)
        if r["party"] is not None:
            raise PermissionError("this agent already has an accountable party")
        r["party"] = party

    def accept(
        self, agent, party, powers, disclosed=(), guard=None, live=(), new_key=None, totals=None
    ):
        """
        guard    {power: [keys]}: each use of that power also needs an order signed by one of those keys
        live     powers that every service must confirm online, so that they stop at once
        new_key  replaces the agent's key, in case the previous owner kept a copy
        totals   {power: [most, seconds]}: the most that may be used in any period of that length
        """
        r = self._now(agent)
        if party is None or party != r["party"]:
            raise PermissionError("only the accountable party can accept")
        if new_key is not None and new_key in self.agents:
            raise PermissionError("that key already belongs to an agent")
        r.update(
            powers=dict(powers),
            rows=tree([leaf(l) for l in disclosed]),
            until=float("inf"),
            guard={p: list(by) for p, by in (guard or {}).items()},
            live=list(live),
            totals={p: [most, period] for p, (most, period) in (totals or {}).items()},
        )
        if new_key is not None:
            r.update(epoch=fresh(), was=r["was"] + [agent])
            self.agents[new_key] = self.agents.pop(agent)

    def current(self, agent, clock):
        """The online answer for live powers."""
        r = self._now(agent)
        return dict(epoch=r["epoch"], powers=r["powers"] if clock < r["until"] else {})

    def hidden(self, agent, found):
        """Keeps only the reported helpers that the owner was not shown."""
        shown = self._now(agent)["rows"][0]
        return {k: l for k, l in found.items() if leaf(l) not in shown}

    def epoch(self, agent):
        return self._now(agent)["epoch"]

    def issue(self, agent, clock):
        r = self._now(agent)
        live = clock < r["until"]
        return self.key.sign(
            "lease",
            dict(
                org=self.name,
                agent=agent,
                epoch=r["epoch"],
                powers=r["powers"] if live else {},
                manifest=root(r["rows"]),
                guard=r["guard"],
                live=r["live"],
                totals=r["totals"],
                was=r["was"],
                nbf=clock,
                exp=min(clock + self.lease, r["until"]) if live else clock + self.lease,
            ),
        )

    def proof(self, agent, link):
        return prove(self._now(agent)["rows"], leaf(link))


def delegate(parent, child_id, powers, epochs, exp):
    return parent.sign(
        "link", dict(parent=parent.id, child=child_id, powers=powers, epochs=epochs, exp=exp)
    )


def request(holder, org, power, amount, nonce, clock, to=None, detail=None):
    """to = the one server this request is for. detail = anything else to fix, such as who is paid."""
    body = dict(org=org, power=power, amount=amount, nonce=nonce, time=clock, to=to, detail=detail)
    return holder.sign("request", body)


def order(signer, org, epoch, actor, power, most, exp, detail=None):
    body = dict(org=org, epoch=epoch, actor=actor, power=power, most=most, exp=exp, detail=detail)
    return signer.sign("order", dict(body, by=signer.id, nonce=fresh()))


class Memory:
    """Remembers what has been used, on one server, until it restarts."""

    def __init__(self):
        self.used, self.spent, self.lock = {}, {}, threading.Lock()

    def use(self, now, once, spend=None):
        """
        once   {key: time after which it can be forgotten}; each key works a single time
        spend  (key, amount, most, seconds), or None
        Returns 'ok', 'replay' or 'total'. Everything is recorded together, or nothing is.
        """
        with self.lock:
            self.used = {k: t for k, t in self.used.items() if t >= now}
            if any(k in self.used for k in once):
                return "replay"
            if spend:
                key, amount, most, period = spend
                past = [(t, x) for t, x in self.spent.get(key, []) if t > now - period]
                if not sum(x for _, x in past) + amount <= most:
                    return "total"
                self.spent[key] = past + [(now, amount)]
            self.used.update(once)
            return "ok"


class Shared:
    """The same record in a database file: survives restarts and serves every process that opens it."""

    def __init__(self, path):
        self.path = path
        db = self._open()
        db.execute("CREATE TABLE IF NOT EXISTS used (key TEXT PRIMARY KEY, until REAL)")
        db.execute("CREATE TABLE IF NOT EXISTS spent (key TEXT, time REAL, amount REAL)")
        db.execute("CREATE INDEX IF NOT EXISTS spent_key ON spent (key, time)")
        db.close()

    def _open(self):
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    def use(self, now, once, spend=None):
        db = self._open()
        try:
            db.execute("BEGIN IMMEDIATE")  # other processes wait here
            db.execute("DELETE FROM used WHERE until < ?", (now,))
            for key, until in once.items():
                if db.execute("SELECT 1 FROM used WHERE key = ?", (key,)).fetchone():
                    return "replay"
                db.execute("INSERT INTO used VALUES (?, ?)", (key, until))
            if spend:
                key, amount, most, period = spend
                db.execute("DELETE FROM spent WHERE key = ? AND time <= ?", (key, now - period))
                find = "SELECT COALESCE(SUM(amount), 0) FROM spent WHERE key = ?"
                if not db.execute(find, (key,)).fetchone()[0] + amount <= most:
                    return "total"
                db.execute("INSERT INTO spent VALUES (?, ?, ?)", (key, now, amount))
            db.execute("COMMIT")
            return "ok"
        finally:
            db.close()  # without COMMIT, nothing above is kept


def filled(x):
    """True if there is something to read: not empty, blank, or made of invisible characters."""
    if isinstance(x, str):
        return any(c.isprintable() and not c.isspace() for c in x)
    if isinstance(x, (dict, list)):
        return bool(x) and all(map(filled, x.values() if isinstance(x, dict) else x))
    return x is not None


def used_key(*parts):
    return H(enc("used", list(parts))).hex()


class Resource:
    def __init__(self, org, org_key, window=30, skip=(), server=None, used=None, ask=None):
        """
        server  this server's own name, so that a request made for one server fails at another
        used    record of used requests: Memory() or Shared(path)
        ask     function (agent, clock) that asks the registry about live powers
        """
        self.org, self.org_key, self.window, self.skip = org, org_key, window, set(skip)
        self.server, self.used, self.ask = server, used or Memory(), ask
        self.found = {}  # undisclosed helpers that tried to act: helper key -> signed delegation

    def check(self, lease, links, proofs, req, clock, order=None):
        """Returns 'ok' or the reason for refusal. `skip` turns off one check, for testing that the tests notice."""
        no = lambda name, bad: bad and name not in self.skip
        try:
            if len(links) > MAX_LINKS:
                return "malformed"
            L, q = lease["body"], req["body"]
            known = lambda kind, body: set(body) <= FIELDS[kind]
            if no("unknown field", not known("request", q)):
                return "unknown field"
            if no("lease signature", not valid("lease", lease, self.org_key)):
                return "lease signature"
            if no("unknown field", not known("lease", L)):
                return "unknown field"
            if no("organization", L["org"] != self.org or q["org"] != self.org):
                return "organization"
            if no("server", q.get("to") != self.server):
                return "server"
            if no("lease time", not L["nbf"] - self.window <= clock <= L["exp"]):
                return "lease time"
            holder, cap = L["agent"], L["powers"].get(q["power"], -1)
            for i, l in enumerate(links):
                b = l["body"]
                # links made with a replaced key still count, but only if the new owner was shown them
                replaced = i == 0 and b["parent"] in L["was"]
                signer = b["parent"] if replaced else holder
                if no("link signature", b["parent"] != signer or not valid("link", l, signer)):
                    return "link signature"
                if no("unknown field", not known("link", b)):
                    return "unknown field"
                if no("link time", clock > b["exp"]):
                    return "link time"
                if no(
                    "undisclosed",
                    (replaced or b["epochs"].get(self.org) != L["epoch"])
                    and not included(leaf(l), proofs[i], L["manifest"]),
                ):
                    if len(self.found) < MAX_FOUND:
                        self.found.setdefault(b["child"], l)
                    return "undisclosed"
                c = b["powers"].get(q["power"], -1)
                cap = c if "narrowing" in self.skip else min(cap, c)
                holder = b["child"]
            if no("holder", not valid("request", req, holder)):
                return "holder"
            if no("power", not 0 <= q["amount"] <= cap):
                return "power"
            if no("request time", abs(clock - q["time"]) > self.window):
                return "request time"
            if q["power"] in L["live"] and "live" not in self.skip:
                try:
                    now = self.ask(L["agent"], clock)
                except Exception:
                    return "live"  # no answer means no access
                if now["epoch"] != L["epoch"]:
                    return "live"
                if q["amount"] > now["powers"].get(q["power"], -1):
                    return "live"
            by = L["guard"].get(q["power"])
            if no("order", by is not None and not self._ordered(order, by, L, q, holder, clock)):
                return "order"
            forget = clock + 4 * self.window
            once = {used_key("request", self.org, holder, q["nonce"]): forget}
            if by is not None and "order" not in self.skip:
                o = order["body"]
                once[used_key("order", self.org, o["by"], o["nonce"])] = o["exp"] + 4 * self.window
            spend = None
            if q["power"] in L["totals"]:
                # counted under the agent's first key, so replacing the key does not start a new count
                first = L["was"][0] if L["was"] else L["agent"]
                key = used_key("total", self.org, first, q["power"])
                spend = (key, q["amount"], *L["totals"][q["power"]])
            got = self.used.use(clock, once, spend)
            return got if no(got, got != "ok") else "ok"
        except sqlite3.Error:
            return "record unavailable"  # refuse when it cannot tell whether a request was used
        except (
            KeyError,
            TypeError,
            IndexError,
            AttributeError,
            ValueError,
            OverflowError,
            RecursionError,
        ):
            return "malformed"

    def _ordered(self, order, by, L, q, holder, clock):
        """The order must be signed by a named key, not by the acting agent, and match this request."""
        if order is None:
            return False
        o = order["body"]
        return (
            set(o) <= FIELDS["order"]
            and filled(o["detail"])  # the approver must be able to see what is being approved
            and o["by"] in by
            and o["by"] != holder
            and valid("order", order, o["by"])
            and (o["org"], o["epoch"], o["actor"]) == (self.org, L["epoch"], holder)
            and (o["power"], o["detail"]) == (q["power"], q.get("detail"))
            and q["amount"] <= o["most"]
            and clock <= o["exp"] <= clock + MAX_ORDER
        )
