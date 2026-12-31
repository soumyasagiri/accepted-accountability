# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Delegrant over HTTP: verifier for the message formats in the Internet-Draft. Research code, not for production.

Chain checks here are the small subset needed to test Delegrant. A real service uses a full chain verifier.
"""

import base64, hashlib, json
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

POWER = "delegrant_power"
MAX_LEASE, MAX_ORDER, MAX_PROOF_AGE, MAX_CHAIN, MAX_PATH, SKEW = 3600, 86400, 60, 32, 64, 5
LEASE_MEMBERS = {"epoch", "manifest", "former", "guard", "live", "totals", "status_uri", "closed"}


class Deny(Exception):
    def __init__(self, status, reason):
        self.status, self.reason = status, reason


def need(ok, status, reason):
    if not ok:
        raise Deny(status, reason)


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64(s):
    if not isinstance(s, str) or "=" in s:
        raise ValueError
    b = base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
    if b64(b) != s:
        raise ValueError
    return b


def sha(b):
    return hashlib.sha256(b).digest()


def once(pairs):  # a member name may appear only once
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError
    return d


def no_float(_):
    raise ValueError


def parse(raw):
    return json.loads(raw, object_pairs_hook=once, parse_float=no_float, parse_constant=no_float)


def canon(x):
    """RFC 8785 for the data used here: strings, integers up to 2^53-1, true, false, null, arrays, objects."""

    def key(k):
        return k.encode("utf-16-be")

    if isinstance(x, dict):
        return "{" + ",".join(canon(k) + ":" + canon(x[k]) for k in sorted(x, key=key)) + "}"
    if isinstance(x, list):
        return "[" + ",".join(map(canon, x)) + "]"
    if isinstance(x, int) and not isinstance(x, bool) and abs(x) > 2**53 - 1:
        raise ValueError
    return json.dumps(x, ensure_ascii=False)


def act_hash(act):
    return b64(sha(canon(act).encode()))


# Keys and signatures


class Key:
    def __init__(self, label):
        self._k = Ed25519PrivateKey.from_private_bytes(sha(b"delegrant test key: " + label.encode()))
        self.jwk = dict(kty="OKP", crv="Ed25519", x=b64(self._k.public_key().public_bytes_raw()))
        self.jkt = thumb(self.jwk)

    def sign(self, typ, claims, **header):
        head = b64(canon(dict(alg="EdDSA", typ=typ, **header)).encode())
        text = head + "." + b64(canon(claims).encode())
        return text + "." + b64(self._k.sign(text.encode()))


def thumb(jwk):
    return b64(sha(canon({k: jwk[k] for k in ("crv", "kty", "x")}).encode()))


def split(token):
    head, body, sig = token.split(".")
    return parse(unb64(head)), parse(unb64(body)), unb64(sig), (head + "." + body).encode()


def verified(token, typ, jwk):
    """Returns the claims, or raises. The algorithm comes from this verifier, not from the token."""
    head, body, sig, text = split(token)
    if head.get("alg") != "EdDSA" or head.get("typ") != typ or "crit" in head:
        raise ValueError
    Ed25519PublicKey.from_public_bytes(unb64(jwk["x"])).verify(sig, text)
    if not isinstance(body, dict):
        raise ValueError
    return body


# Merkle tree, as in RFC 9162


def leaf(token):
    return sha(b"\0" + token.rsplit(".", 1)[0].encode())


def node(a, b):
    return sha(b"\1" + a + b)


def split_at(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def tree_hash(ls):
    if len(ls) < 2:
        return ls[0] if ls else sha(b"")
    k = split_at(len(ls))
    return node(tree_hash(ls[:k]), tree_hash(ls[k:]))


def path(i, ls):
    if len(ls) < 2:
        return []
    k = split_at(len(ls))
    if i < k:
        return path(i, ls[:k]) + [tree_hash(ls[k:])]
    return path(i - k, ls[k:]) + [tree_hash(ls[:k])]


def manifest(tokens):
    ls = sorted({leaf(t) for t in tokens})
    return ls, dict(root=b64(tree_hash(ls)), size=len(ls))


def evidence(tokens, token):
    ls, _ = manifest(tokens)
    i = ls.index(leaf(token))
    return dict(index=i, path=[b64(h) for h in path(i, ls)])


def included(token, ev, man):
    if not isinstance(ev, dict) or set(ev) != {"index", "path"} or len(ev["path"]) > MAX_PATH:
        return False
    fn, sn, r = ev["index"], man["size"] - 1, leaf(token)
    if type(fn) is not int or not 0 <= fn <= sn:
        return False
    for p in map(unb64, ev["path"]):
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node(p, r)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = node(r, p)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and b64(r) == man["root"]


# Service


def powers(details):
    out = {}
    for d in details:
        if d.get("type") != POWER:
            continue
        if set(d) != {"type", "power", "limit", "unit"} or type(d["limit"]) is not int or d["limit"] < 0:
            raise ValueError
        if d["power"] in out:
            raise ValueError
        out[d["power"]] = (d["limit"], d["unit"])
    return out


def filled(x):
    if isinstance(x, str):
        return x.strip() != ""
    if isinstance(x, (dict, list)):
        return bool(x) and all(map(filled, x.values() if isinstance(x, dict) else x))
    return x is not None


def action(rule, body):
    """Builds the action from the request itself. Every field must be named in the rule."""
    need(isinstance(body, dict) and set(body) == {rule["amount"], *rule["details"]}, 403, "unmapped_field")
    amount = body[rule["amount"]]
    details = {f: body[f] for f in rule["details"]}
    need(type(amount) is int and 0 <= amount <= 2**53 - 1 and filled(details), 403, "unmapped_field")
    return dict(power=rule["power"], amount=amount, unit=rule["unit"], details=details)


def check_chain(chain, cfg, now):
    out, holder = [], cfg["chain_issuer"]
    for i, t in enumerate(chain):
        c = verified(t, "application/at+jwt", holder)
        ok = c["del_depth"] == i and c["aud"] == cfg["audience"] and c["nbf"] - SKEW <= now < c["exp"]
        if i:
            p = out[-1]
            ok = ok and c["par_hash"] == b64(sha(chain[i - 1].rsplit(".", 1)[0].encode()))
            ok = ok and c["sub"] == p["sub"] and c["exp"] <= p["exp"]
        else:
            ok = ok and "par_hash" not in c
        need(ok, 401, "chain_invalid")
        out.append(c)
        holder = c["cnf"]["jwk"]
    return out, holder


def check(req, cfg, now, used=None, spent=None, status=None):
    """Returns (200, 'ok') or (HTTP status, reason). used and spent stand for the shared record."""
    used, spent = {} if used is None else used, {} if spent is None else spent
    try:
        return _check(req, cfg, now, used, spent, status)
    except Deny as d:
        return d.status, d.reason
    except (InvalidSignature, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError):
        return 400, "malformed"


def _check(req, cfg, now, used, spent, status):
    h = req["headers"]
    need("Delegrant-Lease" in h, 401, "lease_required")
    chain = parse(unb64(h["WIMSE-Delegation-Chain"]))
    ok = isinstance(chain, list) and 1 <= len(chain) <= MAX_CHAIN and all(isinstance(t, str) for t in chain)
    need(ok and len(set(chain)) == len(chain), 400, "malformed")

    # 1. lease
    try:
        issuer = split(h["Delegrant-Lease"])[1]["iss"]
        L = verified(h["Delegrant-Lease"], "delegrant-lease+jwt", cfg["registries"][issuer])
    except (InvalidSignature, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Deny(401, "lease_invalid") from None
    G = L.get("dgr")
    ok = isinstance(G, dict) and set(G) <= LEASE_MEMBERS and {"epoch", "manifest"} <= set(G) and G["epoch"]
    ok = ok and isinstance(G["manifest"], dict) and {"root", "size"} == set(G["manifest"])
    need(ok, 401, "lease_invalid")
    need(G.get("closed", True) is True, 401, "lease_invalid")
    need(L["aud"] == cfg["audience"], 401, "lease_audience")
    need(L["exp"] - L["iat"] <= MAX_LEASE, 401, "lease_invalid")
    need(L["nbf"] - SKEW <= now < L["exp"], 401, "lease_expired")

    # 2. chain and proof of possession
    try:
        C, holder = check_chain(chain, cfg, now)
        head = split(h["DPoP"])[0]
        D = verified(h["DPoP"], "dpop+jwt", head["jwk"])
        ok = thumb(head["jwk"]) == thumb(holder) and D["htm"] == req["method"] and D["htu"] == req["url"]
        ok = ok and h["Authorization"] == "DPoP " + chain[-1]
        ok = ok and D["ath"] == b64(sha(chain[-1].encode())) and abs(now - D["iat"]) <= MAX_PROOF_AGE
        need(ok, 401, "chain_invalid")
    except (InvalidSignature, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Deny(401, "chain_invalid") from None

    # 3. the lease is for this agent and this key
    root = thumb(C[0]["cnf"]["jwk"])
    former = root in G.get("former", []) and len(chain) > 1
    need(C[0]["client_id"] == L["sub"] and (root == L["cnf"]["jkt"] or former), 403, "agent_mismatch")

    # 4. every delegation is new, or is in the manifest; if the lease is closed, only the manifest counts
    ev = parse(unb64(h["Delegrant-Evidence"])) if "Delegrant-Evidence" in h else [None] * (len(chain) - 1)
    need(isinstance(ev, list) and len(ev) == len(chain) - 1, 400, "malformed")
    for i, c in enumerate(C[1:]):
        epochs = c.get("dgr_epoch", {})
        fresh = epochs.get(L["iss"]) == G["epoch"] and "closed" not in G and not (former and i == 0)
        need(fresh or included(chain[i + 1], ev[i], G["manifest"]), 403, "undisclosed")

    # 5. the action, taken from the request
    act = action(cfg["rules"][req["method"] + " " + req["url"]], parse(req["body"]))
    need(D.get("dgr_act") == act_hash(act), 401, "action_mismatch")
    p = act["power"]

    # 6. accepted powers and limits
    need(p in powers(L["authorization_details"]), 403, "not_accepted")
    for c in [L] + C:
        limit, unit = powers(c["authorization_details"]).get(p, (-1, act["unit"]))
        need(unit == act["unit"] and act["amount"] <= limit, 403, "over_limit")

    # 7. order
    order = None
    if p in G.get("guard", {}):
        need("Delegrant-Order" in h, 403, "order_required")
        try:
            jwk = split(h["Delegrant-Order"])[0]["jwk"]
            order = verified(h["Delegrant-Order"], "delegrant-order+jwt", jwk)
            o = order["dgr"]
            ok = thumb(jwk) in G["guard"][p] and thumb(jwk) != thumb(holder)
            ok = (
                ok
                and set(o) == {"epoch", "act"}
                and o["epoch"] == G["epoch"]
                and canon(o["act"]) == canon(act)
            )
            ok = ok and order["aud"] == cfg["audience"] and order["sub"] == C[-1]["client_id"]
            ok = ok and now < order["exp"] <= now + MAX_ORDER
            need(ok, 403, "order_invalid")
        except (InvalidSignature, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise Deny(403, "order_invalid") from None

    # 8. live powers
    if p in G.get("live", []):
        try:
            S = verified(status, "delegrant-status+jwt", cfg["registries"][L["iss"]])
            ok = S["iss"] == L["iss"] and S["sub"] == L["sub"] and S["aud"] == cfg["audience"]
            ok = ok and S["nonce"] == cfg["status_nonce"] and now < S["exp"] <= now + 60
            need(ok, 503, "status_unavailable")
        except (InvalidSignature, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise Deny(503, "status_unavailable") from None
        limit, unit = powers(S["authorization_details"]).get(p, (-1, act["unit"]))
        need(S["dgr"]["epoch"] == G["epoch"] and act["amount"] <= limit, 403, "superseded")

    # 9. one step: single use and totals. A real record does this in one transaction.
    proof = ("proof", thumb(holder), D["jti"])
    need(proof not in used, 401, "replayed")
    if order:
        once_only = ("order", order["iss"], order["jti"])
        need(once_only not in used, 403, "order_used")
    if p in G.get("totals", {}):
        t, key = G["totals"][p], (L["iss"], L["sub"], p)
        past = [(at, x) for at, x in spent.get(key, []) if at > now - t["period"]]
        need(sum(x for _, x in past) + act["amount"] <= t["limit"], 403, "total_exceeded")
        spent[key] = past + [(now, act["amount"])]
    used[proof] = True
    if order:
        used[once_only] = True
    return 200, "ok"
