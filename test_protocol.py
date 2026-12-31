# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
import unittest
from protocol import (
    MAX_PATH,
    node,
    MAX_LINKS,
    H,
    Key,
    Registry,
    Resource,
    delegate,
    included,
    prove,
    request,
    root,
    tree,
)


def world(skip=()):
    R = Registry("buyer")
    a, kid, hidden = Key(), Key(), Key()
    R.enroll(a.id, "maya")
    R.accept(a.id, "maya", {"read": 100, "pay": 50000})
    l1 = delegate(a, kid.id, {"read": 100, "pay": 900}, {"buyer": R.epoch(a.id)}, 9e9)
    l2 = delegate(a, hidden.id, {"read": 100, "pay": 900}, {"buyer": R.epoch(a.id)}, 9e9)
    return R, a, kid, hidden, l1, l2, Resource("buyer", R.key.id, skip=skip)


def attacks(skip=()):
    """Each entry: the check that should stop it, and what the resource actually said."""
    out = {}
    T = 1000

    def go(name, V, *x, clock=T):
        out[name] = V.check(*x, clock)

    rq = lambda k, p="read", n=1, org="buyer", nonce="n", t=T: request(k, org, p, n, nonce, t)
    R, a, kid, hid, l1, l2, V = world(skip)
    evil = Key()
    L = R.issue(a.id, T)
    go(
        "lease signature",
        V,
        evil.sign("lease", dict(L["body"], powers={"pay": 1e9})),
        [],
        [],
        rq(a, "pay", 1e6),
    )
    S = Registry("seller")
    S.enroll(a.id, "x")
    S.accept(a.id, "x", {"read": 100})
    go("organization", Resource("buyer", S.key.id, skip=skip), S.issue(a.id, T), [], [], rq(a))
    go("lease time", V, L, [], [], rq(a, t=T + 61), clock=T + 61)
    go(
        "link signature",
        V,
        L,
        [delegate(evil, evil.id, {"read": 5}, {"buyer": R.epoch(a.id)}, 9e9)],
        [None],
        rq(evil),
    )
    go(
        "link time",
        V,
        L,
        [delegate(a, kid.id, {"read": 5}, {"buyer": R.epoch(a.id)}, T - 1)],
        [None],
        rq(kid),
    )
    go("holder", V, L, [l1], [None], rq(evil, nonce="h"))
    go("power", V, L, [l1], [None], rq(kid, "pay", 901, nonce="p"))
    grand = delegate(kid, evil.id, {"pay": 5000}, {"buyer": R.epoch(a.id)}, 9e9)
    go("narrowing", V, L, [l1, grand], [None, None], rq(evil, "pay", 5000, nonce="g"))
    go("request time", V, L, [], [], rq(a, t=T - 31, nonce="old"))
    V.check(L, [], [], rq(a, nonce="twice"), T)
    go("replay", V, L, [], [], rq(a, nonce="twice"))
    go("server", V, L, [], [], request(a, "buyer", "read", 1, "s", T, to="other server"))
    R.accept(a.id, "maya", {"pay": 50000}, guard={"pay": [evil.id]})
    go("order", V, R.issue(a.id, T), [], [], rq(a, "pay", 5, nonce="o"))
    R.accept(a.id, "maya", {"pay": 100}, totals={"pay": [150, 3600]})
    capped = R.issue(a.id, T)
    V.check(capped, [], [], rq(a, "pay", 100, nonce="first"), T)
    go("total", V, capped, [], [], rq(a, "pay", 100, nonce="second"))
    extra = dict(rq(a, nonce="extra")["body"], second_account="attacker")
    go("unknown field", V, L, [], [], a.sign("request", extra))
    R.accept(a.id, "maya", {"pay": 50000}, live=["pay"])
    live = R.issue(a.id, T)
    V.ask = R.current
    R.change_owner(a.id, "sam")
    go("live", V, live, [], [], rq(a, "pay", 5, nonce="live"))
    R.accept(a.id, "sam", {"read": 100}, disclosed=[l1])
    L2 = R.issue(a.id, T)
    go("undisclosed", V, L2, [l2], [R.proof(a.id, l1)], rq(hid, nonce="hid"))
    return out


class T(unittest.TestCase):
    def test_attacks_refused_for_the_right_reason(self):
        for want, got in attacks().items():
            with self.subTest(want):
                self.assertEqual(got, "power" if want == "narrowing" else want)

    def test_removing_any_check_lets_its_attack_in(self):
        for name in attacks():
            with self.subTest(name):
                self.assertEqual(attacks(skip=(name,))[name], "ok")

    def test_owner_change(self):
        R, a, kid, hid, l1, l2, V = world()
        R.change_owner(a.id, "sam")
        t = 1000
        self.assertEqual(
            V.check(R.issue(a.id, t), [], [], request(a, "buyer", "read", 1, "1", t), t), "power"
        )  # silence stops everything
        with self.assertRaises(PermissionError):
            R.accept(a.id, "maya", {"pay": 1})
        R.accept(a.id, "sam", {"read": 100}, [l1])
        L = R.issue(a.id, t)
        p = [R.proof(a.id, l1)]
        self.assertEqual(
            V.check(L, [l1], p, request(kid, "buyer", "read", 1, "2", t), t), "ok"
        )  # disclosed helper resumes, same key
        self.assertEqual(
            V.check(L, [l1], p, request(kid, "buyer", "pay", 1, "3", t), t), "power"
        )  # only the accepted power
        self.assertIsNone(R.proof(a.id, l2))
        self.assertEqual(
            V.check(L, [l2], [None], request(hid, "buyer", "read", 1, "4", t), t), "undisclosed"
        )
        n = Key()
        l3 = delegate(a, n.id, {"read": 1}, {"buyer": R.epoch(a.id)}, 9e9)
        self.assertEqual(V.check(L, [l3], [None], request(n, "buyer", "read", 1, "5", t), t), "ok")

    def test_seller_cannot_prepare_links_for_the_next_owner(self):
        R, a, kid, hid, l1, l2, V = world()
        guesses = [0, 1, "1", R.epoch(a.id), None, R.org_epoch]
        planted = [
            delegate(a, hid.id, {"read": 1}, {"buyer": g}, 9e9) for g in guesses
        ]  # signed before the sale, with the real key
        R.change_owner(a.id, "sam")
        R.accept(a.id, "sam", {"read": 100})
        L = R.issue(a.id, 0)
        for i, l in enumerate(planted):
            self.assertEqual(
                V.check(L, [l], [None], request(hid, "buyer", "read", 1, i, 0), 0), "undisclosed"
            )

    def test_continuity_expires_and_cannot_revive_or_widen(self):
        R, a, kid, hid, l1, l2, V = world()
        go = lambda p, n, t: V.check(
            R.issue(a.id, t), [], [], request(a, "buyer", p, n, f"{p}{n}{t}", t), t
        )
        R.change_owner(a.id, "sam", keep=({"read": 10**9, "wire": 5}, [l1], 500))
        self.assertEqual(
            (go("read", 100, 0), go("read", 101, 0), go("wire", 1, 0), go("pay", 1, 0)),
            ("ok", "power", "power", "power"),
        )
        old = R.issue(a.id, 499)
        self.assertEqual(old["body"]["exp"], 500)
        self.assertEqual(go("read", 1, 501), "power")
        R.change_owner(a.id, "lee", keep=({"read": 1}, [], 900))
        self.assertEqual(go("read", 1, 600), "power")  # already dead, stays dead
        R2, a, *_, V2 = world()
        R2.change_of_control(keep={a.id: ({"read": 5}, [], 50)})
        self.assertEqual(
            V2.check(R2.issue(a.id, 0), [], [], request(a, "buyer", "read", 5, "q", 0), 0), "ok"
        )

    def test_company_sale_is_one_write_and_two_consents(self):
        B, S = Registry("buyer"), Registry("seller")
        ks = [Key() for _ in range(50)]
        t = 0
        for r in (B, S):
            for k in ks:
                r.enroll(k.id, "old")
                r.accept(k.id, "old", {"read": 1})
        B.change_of_control()
        VB, VS = Resource("buyer", B.key.id), Resource("seller", S.key.id)
        for i, k in enumerate(ks):
            self.assertEqual(
                VB.check(B.issue(k.id, t), [], [], request(k, "buyer", "read", 1, i, t), t), "power"
            )
            self.assertEqual(
                VS.check(S.issue(k.id, t), [], [], request(k, "seller", "read", 1, i, t), t), "ok"
            )
        B.assign(ks[0].id, "sam")
        B.accept(ks[0].id, "sam", {"read": 1})
        L = B.issue(ks[0].id, t)
        self.assertEqual(VB.check(L, [], [], request(ks[0], "buyer", "read", 1, "z", t), t), "ok")
        self.assertEqual(
            VS.check(L, [], [], request(ks[0], "seller", "read", 1, "z", t), t), "lease signature"
        )

    def test_hostile_input_is_refused_without_crashing(self):
        R, a, kid, hid, l1, l2, V = world()
        t = 1000
        L, q = R.issue(a.id, t), request(a, "buyer", "read", 1, "h", t)
        deep = here = {}
        for _ in range(100000):
            here["x"] = {}
            here = here["x"]
        forged = {"body": dict(L["body"], x=deep), "sig": L["sig"]}
        self.assertEqual(V.check(forged, [], [], q, t), "lease signature")
        huge = request(a, "buyer", "read", 1, "big", 10**400)
        self.assertNotEqual(V.check(L, [], [], huge, t + 0.5), "ok")
        for junk in (None, [], "x", 1, {}, {"body": None, "sig": None}):
            self.assertNotEqual(V.check(junk, [], [], q, t), "ok")
            self.assertNotEqual(V.check(L, [junk], [None], q, t), "ok")
            self.assertNotEqual(V.check(L, [], [], junk, t), "ok")
        many = V.check(L, [l1] * (MAX_LINKS + 1), [None] * (MAX_LINKS + 1), q, t)
        self.assertEqual(many, "malformed")
        self.assertEqual(V.check(L, [], [], q, t), "ok")

    def test_not_a_number_is_never_signed(self):
        for bad in (float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                request(Key(), "buyer", "read", 1, "n", bad)

    def test_assign_cannot_replace_an_owner(self):
        R, a, *_ = world()
        with self.assertRaises(PermissionError):
            R.assign(a.id, "mallory")

    def test_merkle_all_sizes(self):
        for n in range(1, 70):
            xs = [H(bytes([i])) for i in range(n)]
            r = tree(xs)
            for x in xs:
                self.assertTrue(included(x, prove(r, x), root(r)))
            self.assertIsNone(prove(r, H(b"no")))
            self.assertFalse(included(H(b"no"), prove(r, xs[0]), root(r)))
        path = prove(r, xs[0])
        self.assertFalse(included(xs[0], [["x", path[0][1]]] + path[1:], root(r)))
        x, long = xs[0], []
        for _ in range(MAX_PATH + 1):  # a correct proof that is too long
            long.append(["R", xs[1].hex()])
            x = node(x, xs[1])
        self.assertFalse(included(xs[0], long, x.hex()))
        self.assertFalse(included(xs[0], {}, xs[0].hex()))
        self.assertFalse(included(H(b"x"), [], ""))


if __name__ == "__main__":
    unittest.main()
