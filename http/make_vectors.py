# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Writes vectors.json. Usage: python3 make_vectors.py. All keys are made from fixed labels, for tests only."""

import copy, json, os
from wire import *

NOW, URL, AUD, REG = (
    1800000000,
    "https://pay.example/v1/payments",
    "https://pay.example",
    "https://registry.example",
)
AGENT, KID, HID = ("spiffe://corp.example/agent/" + n for n in ("payments", "invoice-matcher", "unlisted"))
K = {
    n: Key(n)
    for n in "registry issuer agent agent-new helper unlisted grandchild approver other thief".split()
}
E0, E1 = b64(sha(b"epoch 0")[:16]), b64(sha(b"epoch 1")[:16])
cap = lambda n, power="payments.create": [dict(type=POWER, power=power, limit=n, unit="USD-cent")]


def dt(signer, client, key, limit, parent=None, epoch=E0, exp=NOW + 86400, **more):
    c = dict(
        iss="https://as.example",
        sub="user:accounts-payable",
        client_id=client,
        aud=AUD,
        iat=NOW - 9000,
        nbf=NOW - 9000,
        exp=exp,
        jti="dt-" + client.rsplit("/")[-1],
        cnf=dict(jwk=key.jwk),
        authorization_details=cap(limit),
        del_depth=0,
    )
    if parent:
        c.update(
            del_depth=split(parent)[1]["del_depth"] + 1, par_hash=b64(sha(parent.rsplit(".", 1)[0].encode()))
        )
        c["dgr_epoch"] = {REG: epoch}
    else:
        c["del_max_depth"] = 4
    c.update(more)
    return signer.sign("application/at+jwt", c)


ROOT = dt(K["issuer"], AGENT, K["agent"], 5000000)
SHOWN = dt(K["agent"], KID, K["helper"], 90000, ROOT)
HIDDEN = dt(K["agent"], HID, K["unlisted"], 90000, ROOT)
MORE = [dt(K["agent"], f"{AGENT}-{i}", Key(f"more {i}"), 100, ROOT) for i in range(4)]
LISTED = [SHOWN] + MORE


def lease(by="registry", drop=(), listed=LISTED, limit=100000, claims={}, **dgr):
    c = dict(
        iss=REG,
        sub=AGENT,
        aud=AUD,
        iat=NOW - 10,
        nbf=NOW - 10,
        exp=NOW + 50,
        jti="lease-1",
        cnf=dict(jkt=K["agent"].jkt),
        authorization_details=cap(limit),
        dgr=dict(epoch=E1, manifest=manifest(listed)[1], **dgr),
    )
    c.update(claims)
    return K[by].sign("delegrant-lease+jwt", {k: v for k, v in c.items() if k not in drop}, kid="reg-1")


BODY = {"amount": 50000, "payee": "ACME-0042", "invoice": "INV-7731"}
RULE = dict(power="payments.create", amount="amount", unit="USD-cent", details=["payee", "invoice"])
CFG = dict(
    audience=AUD,
    registries={REG: K["registry"].jwk},
    chain_issuer=K["issuer"].jwk,
    rules={"POST " + URL: RULE},
    status_nonce="n-0S6_WzA2Mj",
)


def req(chain, key, L, ev=None, body=BODY, order=None, jti="p1", signed=None, method="POST", url=URL, **d):
    act = dict(
        power=RULE["power"],
        amount=body.get("amount"),
        unit="USD-cent",
        details={f: body.get(f) for f in RULE["details"]},
    )
    c = dict(
        jti=jti,
        htm=method,
        htu=url,
        iat=NOW,
        ath=b64(sha(chain[-1].encode())),
        dgr_act=act_hash(signed or act),
    )
    c.update(d)
    h = {
        "Authorization": "DPoP " + chain[-1],
        "WIMSE-Delegation-Chain": b64(canon(chain).encode()),
        "DPoP": key.sign("dpop+jwt", c, jwk=key.jwk),
    }
    if L:
        h["Delegrant-Lease"] = L
    if ev is not None:
        h["Delegrant-Evidence"] = b64(canon(ev).encode())
    if order:
        h["Delegrant-Order"] = order
    return dict(method="POST", url=URL, headers=h, body=json.dumps(body))


def order(by="approver", sub=KID, body=BODY, epoch=E1, exp=NOW + 600, jti="order-1", aud=AUD, **more):
    act = dict(
        power=RULE["power"],
        amount=body["amount"],
        unit="USD-cent",
        details={f: body[f] for f in RULE["details"]},
    )
    c = dict(
        iss="mailto:sam@corp.example",
        sub=sub,
        aud=aud,
        iat=NOW - 60,
        exp=exp,
        jti=jti,
        dgr=dict(epoch=epoch, act=act, **more),
    )
    return K[by].sign("delegrant-order+jwt", c, jwk=K[by].jwk)


def status(
    epoch=E1, limit=100000, exp=NOW + 5, nonce=CFG["status_nonce"], by="registry", iss=REG, sub=AGENT, aud=AUD
):
    c = dict(
        iss=iss,
        sub=sub,
        aud=aud,
        iat=NOW,
        exp=exp,
        nonce=nonce,
        authorization_details=cap(limit),
        dgr=dict(epoch=epoch),
    )
    return K[by].sign("delegrant-status+jwt", c, kid="reg-1")


C, EV = [ROOT, SHOWN], [evidence(LISTED, SHOWN)]
OUT = []


def case(id, why, r, code, reason, now=NOW, **extra):
    seq = (
        [dict(request=x, now=n, expect=dict(status=c, reason=w)) for x, n, c, w in r]
        if isinstance(r, list)
        else None
    )
    steps = seq or [dict(request=r, now=now, expect=dict(status=code, reason=reason))]
    for s in steps:
        s.update({k: v for k, v in extra.items() if k == "status_token"})
    OUT.append(dict(id=id, description=why, config=CFG, steps=steps))


help_ = lambda L, **k: req(C, K["helper"], L, EV, **k)
# accepted
case("DG-P01", "A disclosed helper resumes with the key and token it already had", help_(lease()), 200, "ok")
case("DG-P02", "The agent itself acts, with no helper", req([ROOT], K["agent"], lease()), 200, "ok")
new = dt(K["agent"], HID, K["unlisted"], 90000, ROOT, epoch=E1)
case(
    "DG-P03",
    "A delegation made after the change needs no evidence",
    req([ROOT, new], K["unlisted"], lease()),
    200,
    "ok",
)
grand = dt(K["helper"], KID + "-2", K["grandchild"], 60000, SHOWN)
both = LISTED + [grand]
case(
    "DG-P04",
    "Two levels of helpers, both disclosed",
    req(
        [ROOT, SHOWN, grand],
        K["grandchild"],
        lease(listed=both),
        [evidence(both, SHOWN), evidence(both, grand)],
    ),
    200,
    "ok",
)
rekey = dict(claims=dict(cnf=dict(jkt=K["agent-new"].jkt)), former=[K["agent"].jkt])
case(
    "DG-P05", "The agent's key was replaced; a disclosed helper still works", help_(lease(**rekey)), 200, "ok"
)
root2 = dt(K["issuer"], AGENT, K["agent-new"], 5000000)
case("DG-P06", "The agent acts with its new key", req([root2], K["agent-new"], lease(**rekey)), 200, "ok")
guard = dict(guard={"payments.create": [K["approver"].jkt]})
case("DG-P07", "A guarded power with a matching order", help_(lease(**guard), order=order()), 200, "ok")
live = dict(live=["payments.create"], status_uri=REG + "/status")
case(
    "DG-P08", "A live power confirmed by the registry", help_(lease(**live)), 200, "ok", status_token=status()
)
one = [SHOWN]
case(
    "DG-P09",
    "A manifest with a single entry has an empty path",
    req(C, K["helper"], lease(listed=one), [evidence(one, SHOWN)]),
    200,
    "ok",
)
total = dict(totals={"payments.create": dict(limit=100000, period=86400)})
T = lease(**total)
case(
    "DG-P10",
    "Total reached by an agent and its helper together, then refused",
    [
        (help_(T, jti="a"), NOW, 200, "ok"),
        (req([ROOT], K["agent"], T, jti="b"), NOW + 1, 200, "ok"),
        (help_(T, jti="c"), NOW + 2, 403, "total_exceeded"),
    ],
    0,
    "",
)
case(
    "DG-P11",
    "Closed lease; a helper registered after the change",
    req([ROOT, new], K["unlisted"], lease(listed=LISTED + [new], closed=True), [evidence(LISTED + [new], new)]),
    200,
    "ok",
)
# refused: lease
case("DG-N01", "No lease", help_(None), 401, "lease_required")
case(
    "DG-N02",
    "Lease signed by someone other than the registry",
    help_(lease(by="thief")),
    401,
    "lease_invalid",
)
case(
    "DG-N03",
    "Lease for another service",
    help_(lease(claims=dict(aud="https://hr.example"))),
    401,
    "lease_audience",
)
case(
    "DG-N04",
    "Lease used at the moment it expires",
    help_(lease(), iat=NOW + 50),
    401,
    "lease_expired",
    now=NOW + 50,
)
case(
    "DG-N05",
    "Lease lasting longer than the service allows",
    help_(lease(claims=dict(exp=NOW + 7200))),
    401,
    "lease_invalid",
)
case(
    "DG-N06",
    "Lease with a restriction this service does not know",
    help_(lease(weekdays_only=True)),
    401,
    "lease_invalid",
)
case(
    "DG-N07",
    "Lease of a different agent",
    help_(lease(claims=dict(sub="spiffe://corp.example/agent/hr"))),
    403,
    "agent_mismatch",
)
case(
    "DG-N08",
    'Lease with a "closed" member that is not true',
    help_(lease(closed=False)),
    401,
    "lease_invalid",
)
# refused: disclosure
hid = [ROOT, HIDDEN]
case("DG-N10", "A helper the new owner was not shown", req(hid, K["unlisted"], lease()), 403, "undisclosed")
case(
    "DG-N11",
    "The same helper with evidence copied from a disclosed one",
    req(hid, K["unlisted"], lease(), EV),
    403,
    "undisclosed",
)
case("DG-N12", "A disclosed helper that sends no evidence", req(C, K["helper"], lease()), 403, "undisclosed")
bad = copy.deepcopy(EV)
bad[0]["index"] += 1
case("DG-N13", "Evidence with the wrong position", req(C, K["helper"], lease(), bad), 403, "undisclosed")
long = copy.deepcopy(EV)
long[0]["path"].append(long[0]["path"][0])
case("DG-N14", "Evidence with an extra step", req(C, K["helper"], lease(), long), 403, "undisclosed")
case(
    "DG-N15",
    "Second-level helper not shown, first level shown",
    req([ROOT, SHOWN, grand], K["grandchild"], lease(), EV + [None]),
    403,
    "undisclosed",
)
case(
    "DG-N16",
    "Nothing was disclosed",
    req(C, K["helper"], lease(listed=[]), [dict(index=0, path=[])]),
    403,
    "undisclosed",
)
case(
    "DG-N17",
    "The previous owner acts with the replaced key",
    req([ROOT], K["agent"], lease(**rekey)),
    403,
    "agent_mismatch",
)
late = dt(K["agent"], HID, K["thief"], 90000, ROOT, epoch=E1)
case(
    "DG-N18",
    "The replaced key signs a new delegation using the current epoch",
    req([ROOT, late], K["thief"], lease(**rekey)),
    403,
    "undisclosed",
)
case(
    "DG-N19",
    "Closed lease; a helper made after the change but never registered",
    req([ROOT, new], K["unlisted"], lease(closed=True)),
    403,
    "undisclosed",
)
# refused: request
case(
    "DG-N20",
    "A stolen helper token used with another key",
    req(C, K["thief"], lease(), EV),
    401,
    "chain_invalid",
)
case(
    "DG-N21",
    "Amount changed after signing",
    help_(
        lease(),
        signed=dict(
            power="payments.create",
            amount=100,
            unit="USD-cent",
            details={"payee": "ACME-0042", "invoice": "INV-7731"},
        ),
    ),
    401,
    "action_mismatch",
)
case(
    "DG-N22",
    "Body has a field that no rule covers",
    help_(lease(), body=dict(BODY, second_payee="THIEF-1")),
    403,
    "unmapped_field",
)
case("DG-N23", "Blank payee", help_(lease(), body=dict(BODY, payee="  ")), 403, "unmapped_field")
case(
    "DG-N24",
    "Power the new owner did not accept",
    help_(lease(claims=dict(authorization_details=cap(5, "invoices.read")))),
    403,
    "not_accepted",
)
case("DG-N25", "More than the new owner accepted", help_(lease(limit=49999)), 403, "over_limit")
case(
    "DG-N26",
    "More than the helper was given",
    help_(lease(limit=5000000), body=dict(BODY, amount=90001)),
    403,
    "over_limit",
)
case(
    "DG-N27",
    "The same request sent twice",
    [(help_(lease()), NOW, 200, "ok"), (help_(lease()), NOW + 1, 401, "replayed")],
    0,
    "",
)
case(
    "DG-N28",
    "Proof made for another address",
    help_(lease(), url="https://other.example/v1/payments"),
    401,
    "chain_invalid",
)
# refused: orders, live powers
G = lease(**guard)
case(
    "DG-N30",
    "A blocked helper persuades an approved one, but there is no order",
    help_(G),
    403,
    "order_required",
)
case(
    "DG-N31", "Order signed by the blocked helper", help_(G, order=order(by="unlisted")), 403, "order_invalid"
)
self_ = lease(guard={"payments.create": [K["helper"].jkt]})
case(
    "DG-N32",
    "The acting helper signs its own order",
    help_(self_, order=order(by="helper")),
    403,
    "order_invalid",
)
case(
    "DG-N33",
    "Order for another payee",
    help_(G, order=order(body=dict(BODY, payee="OTHER-1"))),
    403,
    "order_invalid",
)
case("DG-N34", "Order for another helper", help_(G, order=order(sub=HID)), 403, "order_invalid")
case("DG-N35", "Order from before the change of owner", help_(G, order=order(epoch=E0)), 403, "order_invalid")
case(
    "DG-N36",
    "Order used twice",
    [
        (help_(G, order=order(), jti="a"), NOW, 200, "ok"),
        (help_(G, order=order(), jti="b"), NOW + 1, 403, "order_used"),
    ],
    0,
    "",
)
case("DG-N37", "Live power, registry cannot be reached", help_(lease(**live)), 503, "status_unavailable")
case(
    "DG-N38",
    "Live power, owner has changed since the lease was issued",
    help_(lease(**live)),
    403,
    "superseded",
    status_token=status(epoch=b64(sha(b"epoch 2")[:16])),
)
case(
    "DG-N39",
    "Live power, old answer replayed",
    help_(lease(**live)),
    503,
    "status_unavailable",
    status_token=status(nonce="old"),
)

case(
    "DG-N40",
    "Live power, the owner has withdrawn it",
    help_(lease(**live)),
    403,
    "superseded",
    status_token=status(limit=0),
)
S5 = lambda id, why, **k: case(
    id, why, help_(lease(**live)), 503, "status_unavailable", status_token=status(**k)
)
S5("DG-N41", "Live power, the answer has expired", exp=NOW)
S5("DG-N42", "Live power, the answer is valid for too long", exp=NOW + 3600)
S5("DG-N43", "Live power, answer about another agent", sub="spiffe://corp.example/agent/hr")
S5("DG-N44", "Live power, answer for another service", aud="https://hr.example")
S5("DG-N45", "Live power, answer signed by someone else", by="thief")
S5("DG-N46", "Live power, answer names another registry", iss="https://registry.other.example")
O4 = lambda id, why, **k: case(id, why, help_(G, order=order(**k)), 403, "order_invalid")
O4("DG-N47", "Order for another service", aud="https://hr.example")
O4("DG-N48", "Order that has expired", exp=NOW)
O4("DG-N49", "Order valid for more than 24 hours", exp=NOW + 86401)
O4("DG-N50", "Order with a member this service does not know", only_if="stock arrives")
# refused: chain and proof of possession, checked by the chain protocol and DPoP
short_ = dt(K["agent"], KID, K["helper"], 90000, ROOT, exp=NOW)
X = lambda id, why, t, **k: case(
    id, why, req([ROOT, t], K["helper"], lease(listed=[t]), [evidence([t], t)], **k), 401, "chain_invalid"
)
X("DG-N60", "Disclosed delegation that has expired", short_)
X(
    "DG-N61",
    "Delegation that outlives its parent",
    dt(K["agent"], KID, K["helper"], 90000, ROOT, exp=NOW + 90000),
)
X(
    "DG-N62",
    "Delegation for another service",
    dt(K["agent"], KID, K["helper"], 90000, ROOT, aud="https://hr.example"),
)
X(
    "DG-N63",
    "Delegation linked to a different parent",
    dt(K["agent"], KID, K["helper"], 90000, ROOT, par_hash=b64(sha(b"other"))),
)
X(
    "DG-N64",
    "Delegation that changes the principal",
    dt(K["agent"], KID, K["helper"], 90000, ROOT, sub="user:someone-else"),
)
X("DG-N65", "Delegation with the wrong depth", dt(K["agent"], KID, K["helper"], 90000, ROOT, del_depth=2))
case(
    "DG-N66",
    "Main token that claims to have a parent",
    req([dt(K["issuer"], AGENT, K["agent"], 5000000, par_hash=b64(sha(b"x")))], K["agent"], lease()),
    401,
    "chain_invalid",
)
case("DG-N67", "Proof that is too old", help_(lease(), iat=NOW - 61), 401, "chain_invalid")
case("DG-N68", "Proof made for another token", help_(lease(), ath=b64(sha(b"x"))), 401, "chain_invalid")
case("DG-N69", "Proof made for another method", help_(lease(), method="GET"), 401, "chain_invalid")
swap = help_(lease())
swap["headers"]["Authorization"] = "DPoP " + ROOT
case("DG-N70", "Access token is not the last token of the chain", swap, 401, "chain_invalid")
case(
    "DG-N71",
    "Evidence list shorter than the chain",
    help_(lease()) | dict(headers=help_(lease())["headers"] | {"Delegrant-Evidence": b64(b"[]")}),
    400,
    "malformed",
)

twice = help_(lease())
twice["headers"]["WIMSE-Delegation-Chain"] = b64(canon([ROOT, SHOWN, SHOWN]).encode())
case("DG-N72", "Chain that repeats a token", twice, 400, "malformed")

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "vectors.json"), "w") as f:
        json.dump(OUT, f, indent=1)
    print(len(OUT), "cases")
