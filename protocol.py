"""Delegrant protocol: reference implementation. Research code, not for production.

A resource checks a request offline using one public key per organization and its own clock:
  Lease   signed by the resource's own organization: root agent, epoch, accepted powers, manifest root, expiry
  Links   parent agent -> child agent, each only able to narrow powers, stamped with the epoch they were made in
  Proof   for every link older than the current epoch, evidence that the new owner was shown it and kept it
  Holder  signature by the acting agent over the exact request
"""

import hashlib, json, secrets
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey as Priv,
    Ed25519PublicKey as Pub,
)

MAX_LINKS, MAX_PATH = 32, 64  # bound the work a single request can cause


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

    def _start(
        self, a, party, keep, org
    ):  # keep = (powers, disclosed links, until): the continuity list
        powers, links, until = keep or ({}, (), 0)
        self.agents[a] = dict(
            party=party,
            epoch=fresh(),
            org=org,
            powers=dict(powers),
            rows=tree([leaf(l) for l in links]),
            until=until,
        )

    def _now(self, a):  # an organization-wide change makes every record stale at once
        r = self.agents[a]
        if r["org"] != self.org_epoch:
            self._start(a, None, self._within(r, self.keep.get(a)), self.org_epoch)
        return self.agents[a]

    @staticmethod
    def _within(r, keep):  # continuity can only keep powers that were still alive
        return keep and (
            {p: min(c, r["powers"][p]) for p, c in keep[0].items() if p in r["powers"]},
            keep[1],
            min(keep[2], r["until"]),
        )

    def enroll(self, agent, party):
        self._start(agent, party, None, self.org_epoch)

    def change_owner(self, agent, party, keep=None):
        self._start(agent, party, self._within(self._now(agent), keep), self.org_epoch)

    def change_of_control(self, keep=None):
        self.org_epoch, self.keep = fresh(), keep or {}  # one write, however many agents exist

    def assign(self, agent, party):
        r = self._now(agent)
        if r["party"] is not None:
            raise PermissionError("this agent already has an accountable party")
        r["party"] = party

    def accept(self, agent, party, powers, disclosed=()):
        r = self._now(agent)
        if party is None or party != r["party"]:
            raise PermissionError("only the accountable party can accept")
        r.update(powers=dict(powers), rows=tree([leaf(l) for l in disclosed]), until=float("inf"))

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


def request(holder, org, power, amount, nonce, clock):
    return holder.sign(
        "request", dict(org=org, power=power, amount=amount, nonce=nonce, time=clock)
    )


class Resource:
    def __init__(self, org, org_key, window=30, skip=()):
        self.org, self.org_key, self.window, self.skip, self.seen = (
            org,
            org_key,
            window,
            set(skip),
            {},
        )

    def check(self, lease, links, proofs, req, clock):
        """Returns 'ok' or the reason for refusal. `skip` turns off one check, for testing that the tests notice."""
        no = lambda name, bad: bad and name not in self.skip
        try:
            if len(links) > MAX_LINKS:
                return "malformed"
            L, q = lease["body"], req["body"]
            if no("lease signature", not valid("lease", lease, self.org_key)):
                return "lease signature"
            if no("organization", L["org"] != self.org or q["org"] != self.org):
                return "organization"
            if no("lease time", not L["nbf"] - self.window <= clock <= L["exp"]):
                return "lease time"
            holder, cap = L["agent"], L["powers"].get(q["power"], -1)
            for i, l in enumerate(links):
                b = l["body"]
                if no("link signature", b["parent"] != holder or not valid("link", l, holder)):
                    return "link signature"
                if no("link time", clock > b["exp"]):
                    return "link time"
                if no(
                    "undisclosed",
                    b["epochs"].get(self.org) != L["epoch"]
                    and not included(leaf(l), proofs[i], L["manifest"]),
                ):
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
            self.seen = {n: t for n, t in self.seen.items() if clock - t <= 2 * self.window}
            if no("replay", (holder, q["nonce"]) in self.seen):
                return "replay"
            self.seen[(holder, q["nonce"])] = clock
            return "ok"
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
