# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Tests for the optional controls: orders, live powers, key replacement, shared records, and signed changes."""

import copy, os, random, tempfile, threading, unittest
from office import Office, approve, command, log_is_intact
from protocol import Key, Memory, Registry, Resource, Shared, delegate, order, request

T = 1000


def setup(**how):
    """Sam owns agent a. Helper kid was shown to him, helper hid was not."""
    R, a, kid, hid, sam = Registry("o"), Key(), Key(), Key(), Key()
    R.enroll(a.id, "maya")
    R.accept(a.id, "maya", {"pay": 1000, "read": 9})
    e = {"o": R.epoch(a.id)}
    l1, l2 = (delegate(a, k.id, {"pay": 900, "read": 9}, e, 9e9) for k in (kid, hid))
    R.change_owner(a.id, "sam")
    R.accept(a.id, "sam", {"pay": 1000, "read": 9}, [l1], **how)
    return R, a, kid, hid, sam, l1, l2


class Orders(unittest.TestCase):
    def setUp(self):
        self.sam = Key()
        self.R, self.a, self.kid, self.hid, _, self.l1, self.l2 = setup(
            guard={"pay": [self.sam.id]}
        )
        self.L, self.P = self.R.issue(self.a.id, T), [self.R.proof(self.a.id, self.l1)]
        self.V, self.n = Resource("o", self.R.key.id), 0

    def pay(self, o, amount=50, detail="acme", power="pay"):
        self.n += 1
        q = request(self.kid, "o", power, amount, self.n, T, detail=detail)
        return self.V.check(self.L, [self.l1], self.P, q, T, o)

    def order(
        self, by=None, actor=None, power="pay", most=50, exp=T + 60, detail="acme", epoch=None
    ):
        epoch = epoch or self.R.epoch(self.a.id)
        return order(by or self.sam, "o", epoch, actor or self.kid.id, power, most, exp, detail)

    def test_blocked_helper_cannot_get_an_approved_one_to_pay(self):
        self.assertEqual(self.pay(None), "order")
        self.assertEqual(self.pay(self.order(by=self.hid)), "order")
        self.assertEqual(self.pay(self.order(by=self.kid)), "order")
        self.assertEqual(self.pay(self.order()), "ok")

    def test_unguarded_powers_need_no_order_so_the_gap_remains_there(self):
        self.assertEqual(self.pay(None, amount=1, power="read"), "ok")

    def test_order_fits_one_use_only(self):
        o = self.order()
        self.assertEqual(self.pay(o), "ok")
        self.assertEqual(self.pay(o), "replay")

    def test_order_must_match_the_request(self):
        for o in (
            self.order(most=49),
            self.order(detail="other supplier"),
            self.order(actor=self.a.id),
            self.order(power="read"),
            self.order(exp=T - 1),
            self.order(exp=T + 10**6),
            self.order(epoch="0" * 32),
            dict(self.order(), sig="00" * 64),
        ):
            self.assertEqual(self.pay(o), "order")
        self.assertEqual(self.pay({"body": None}), "malformed")

    def test_details_must_be_filled_in(self):
        for blank in (
            None,
            "",
            "  \n",
            "\u200b",
            {},
            [],
            {"to": " "},
            {"to": "acme", "bank": None},
        ):
            self.assertEqual(self.pay(self.order(detail=blank), detail=blank), "order")
        full = {"to": "acme", "account": "1234"}
        self.assertEqual(self.pay(self.order(detail=full), detail=full), "ok")
        self.assertEqual(self.pay(self.order(detail="acme"), detail=full), "order")

    def test_order_with_an_unknown_field_is_refused(self):
        body = dict(self.order()["body"], note="also approve the next one")
        self.assertEqual(self.pay(self.sam.sign("order", body)), "order")

    def test_acting_agent_cannot_order_for_itself_even_if_named(self):
        self.R.accept(self.a.id, "sam", {"pay": 1000}, [self.l1], guard={"pay": [self.kid.id]})
        self.L = self.R.issue(self.a.id, T)
        self.assertEqual(self.pay(self.order(by=self.kid)), "order")

    def test_guarded_powers_do_not_continue_after_a_change(self):
        self.R.change_owner(self.a.id, "next", keep=({"pay": 1000, "read": 9}, (), T + 100))
        self.assertEqual(self.R.issue(self.a.id, T)["body"]["powers"], {"read": 9})


class Live(unittest.TestCase):
    def test_live_powers_stop_at_once_and_others_survive_an_outage(self):
        R, a, *_ = setup(live=["pay"])
        L, q = R.issue(a.id, T), lambda p, n: request(a, "o", p, 1, n, T)
        V = Resource("o", R.key.id, ask=R.current)
        self.assertEqual(V.check(L, [], [], q("pay", 1), T), "ok")

        def down(*_):
            raise ConnectionError

        off = Resource("o", R.key.id, ask=down)
        self.assertEqual(off.check(L, [], [], q("pay", 2), T), "live")
        self.assertEqual(off.check(L, [], [], q("read", 3), T), "ok")
        self.assertEqual(Resource("o", R.key.id).check(L, [], [], q("pay", 4), T), "live")
        R.accept(a.id, "sam", {"read": 9}, live=["pay"])  # same owner withdraws the power
        self.assertEqual(V.check(L, [], [], q("pay", 5), T), "live")
        R.change_owner(a.id, "next")
        self.assertEqual(V.check(L, [], [], q("pay", 6), T), "live")
        R.accept(
            a.id, "next", {"pay": 1000}, live=["pay"]
        )  # a new yes does not revive an old lease
        self.assertEqual(V.check(L, [], [], q("pay", 7), T), "live")

    def test_live_marking_survives_a_change_of_owner(self):
        R, a, *_ = setup(live=["pay"])
        R.change_owner(a.id, "next", keep=({"pay": 5}, (), T + 100))
        self.assertEqual(R.issue(a.id, T)["body"]["live"], ["pay"])


class KeyReplacement(unittest.TestCase):
    def test_copied_key_is_useless_and_helpers_keep_working(self):
        new = Key()
        R, a, kid, hid, _, l1, l2 = setup(new_key=new.id)
        V, L, P = Resource("o", R.key.id), R.issue(new.id, T), [R.proof(new.id, l1)]
        q = lambda k, n: request(k, "o", "pay", 5, n, T)
        self.assertEqual(V.check(L, [], [], q(new, 1), T), "ok")
        self.assertEqual(V.check(L, [l1], P, q(kid, 2), T), "ok")
        self.assertEqual(V.check(L, [], [], q(a, 3), T), "holder")
        self.assertEqual(V.check(L, [l2], [None], q(hid, 4), T), "undisclosed")
        spy = Key()  # the old key signs a fresh delegation, using the current epoch
        late = delegate(a, spy.id, {"pay": 5}, {"o": R.epoch(new.id)}, 9e9)
        self.assertEqual(V.check(L, [late], [None], q(spy, 5), T), "undisclosed")
        self.assertRaises(KeyError, R.issue, a.id, T)

    def test_helpers_still_work_after_a_second_change(self):
        new = Key()
        R, a, kid, _, _, l1, _ = setup(new_key=new.id)
        R.change_owner(new.id, "next")
        R.accept(new.id, "next", {"pay": 7}, [l1])
        q = request(kid, "o", "pay", 7, 1, T)
        got = Resource("o", R.key.id).check(R.issue(new.id, T), [l1], [R.proof(new.id, l1)], q, T)
        self.assertEqual(got, "ok")

    def test_helpers_from_the_first_key_work_after_two_replacements(self):
        one, two = Key(), Key()
        R, a, kid, _, _, l1, _ = setup(new_key=one.id)
        R.accept(one.id, "sam", {"pay": 7}, [l1], new_key=two.id)
        q = request(kid, "o", "pay", 7, 1, T)
        got = Resource("o", R.key.id).check(R.issue(two.id, T), [l1], [R.proof(two.id, l1)], q, T)
        self.assertEqual(got, "ok")

    def test_cannot_take_over_the_key_of_another_agent(self):
        R, a, *_ = setup()
        R.enroll("other", "x")
        self.assertRaises(PermissionError, R.accept, a.id, "sam", {}, (), None, (), "other")


class HiddenHelpers(unittest.TestCase):
    def test_hidden_helper_is_reported_when_it_tries_and_shown_ones_are_not(self):
        R, a, kid, hid, _, l1, l2 = setup()
        V, L = Resource("o", R.key.id), R.issue(a.id, T)
        V.check(L, [l2], [None], request(hid, "o", "read", 1, 1, T), T)
        V.check(L, [l1], [None], request(kid, "o", "read", 1, 2, T), T)  # forgot its proof
        self.assertEqual(list(R.hidden(a.id, V.found)), [hid.id])

    def test_invented_helpers_are_not_reported(self):
        R, a, kid, hid, _, l1, l2 = setup()
        V, fake = Resource("o", R.key.id), Key()
        made_up = dict(delegate(fake, hid.id, {"read": 1}, {}, 9e9))
        made_up["body"] = dict(made_up["body"], parent=a.id)
        V.check(R.issue(a.id, T), [made_up], [None], request(hid, "o", "read", 1, 1, T), T)
        self.assertEqual(V.found, {})


class Totals(unittest.TestCase):
    def spend(self, V, L, key, amount, n, links=(), proofs=(), at=T):
        q = request(key, "o", "pay", amount, n, at)
        return V.check(L, list(links), list(proofs), q, at)

    def test_total_is_shared_by_the_agent_and_its_helpers(self):
        R, a, kid, _, _, l1, _ = setup(totals={"pay": [1500, 3600]})
        V, L, P = Resource("o", R.key.id), R.issue(a.id, T), [R.proof(a.id, l1)]
        self.assertEqual(self.spend(V, L, a, 1000, 1), "ok")
        self.assertEqual(self.spend(V, L, kid, 501, 2, [l1], P), "total")
        self.assertEqual(self.spend(V, L, kid, 500, 3, [l1], P), "ok")
        self.assertEqual(self.spend(V, L, a, 1, 4), "total")
        self.assertEqual(self.spend(V, L, a, 1001, 5), "power")

    def test_limit_applies_to_any_period_of_that_length(self):
        for used in (Memory(), Shared(os.path.join(tempfile.mkdtemp(), "u.db"))):
            R, a, *_ = setup(totals={"pay": [1000, 3600]})
            V = Resource("o", R.key.id, used=used)
            go = lambda amount, n, at: self.spend(V, R.issue(a.id, at), a, amount, n, at=at)
            self.assertEqual(go(600, 1, T), "ok")
            self.assertEqual(go(400, 2, T + 3000), "ok")
            self.assertEqual(go(1, 3, T + 3599), "total")
            self.assertEqual(go(601, 4, T + 3600), "total")
            self.assertEqual(go(600, 5, T + 3600), "ok")

    def test_neither_a_new_key_nor_a_new_owner_starts_a_new_count(self):
        limit, new = {"pay": [1000, 3600]}, Key()
        R, a, *_ = setup(totals=limit)
        V = Resource("o", R.key.id)
        self.assertEqual(self.spend(V, R.issue(a.id, T), a, 1000, 1), "ok")
        R.accept(a.id, "sam", {"pay": 1000}, new_key=new.id, totals=limit)
        self.assertEqual(self.spend(V, R.issue(new.id, T), new, 1, 2), "total")
        R.change_owner(new.id, "next", keep=({"pay": 1000}, (), T + 100))
        self.assertEqual(self.spend(V, R.issue(new.id, T), new, 1, 3), "total")

    def test_a_refused_request_uses_nothing_up(self):
        sam = Key()
        R, a, *_ = setup(guard={"pay": [sam.id]}, totals={"pay": [100, 60]})
        V, L = Resource("o", R.key.id), R.issue(a.id, T)
        o = order(sam, "o", R.epoch(a.id), a.id, "pay", 200, T + 60, "acme")
        ask = lambda amount, n: request(a, "o", "pay", amount, n, T, detail="acme")
        self.assertEqual(V.check(L, [], [], ask(101, 1), T, o), "total")
        self.assertEqual(V.check(L, [], [], ask(100, 1), T, o), "ok")
        self.assertEqual(V.check(L, [], [], ask(1, 2), T, o), "replay")

    def test_parallel_requests_cannot_exceed_the_total(self):
        with tempfile.TemporaryDirectory() as d:
            R, a, *_ = setup(totals={"pay": [500, 3600]})
            L, path = R.issue(a.id, T), os.path.join(d, "u.db")
            for stores in ([Memory()] * 20, [Shared(path) for _ in range(20)]):
                got, gate = [], threading.Barrier(20)

                def go(n):
                    V = Resource("o", R.key.id, used=stores[n])
                    gate.wait()
                    got.append(self.spend(V, L, a, 100, n))

                ts = [threading.Thread(target=go, args=(n,)) for n in range(20)]
                [t.start() for t in ts], [t.join() for t in ts]
                self.assertEqual((got.count("ok"), got.count("total")), (5, 15))


class UnknownFields(unittest.TestCase):
    def test_every_message_type_is_strict(self):
        R, a, kid, _, _, l1, _ = setup()
        V, L, q = Resource("o", R.key.id), R.issue(a.id, T), request(a, "o", "read", 1, 1, T)
        lease = R.key.sign("lease", dict(L["body"], only_on="weekdays"))
        self.assertEqual(V.check(lease, [], [], q, T), "unknown field")
        link = a.sign("link", dict(l1["body"], only_on="weekdays"))
        q = request(kid, "o", "read", 1, 2, T)
        self.assertEqual(V.check(L, [link], [None], q, T), "unknown field")


class SharedRecord(unittest.TestCase):
    def test_request_works_once_across_servers_and_restarts(self):
        R, a, *_ = setup()
        L, q = R.issue(a.id, T), request(a, "o", "read", 1, "n", T)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "used.db")
            one, two = (Resource("o", R.key.id, used=Shared(path)) for _ in "ab")
            self.assertEqual(one.check(L, [], [], q, T), "ok")
            self.assertEqual(two.check(L, [], [], q, T), "replay")
            again = Resource("o", R.key.id, used=Shared(path))
            self.assertEqual(again.check(L, [], [], q, T), "replay")

    def test_only_one_of_many_simultaneous_attempts_wins(self):
        with tempfile.TemporaryDirectory() as d:
            for store in (Memory(), Shared(os.path.join(d, "u.db"))):
                wins, gate = [], threading.Barrier(16)

                def go():
                    gate.wait()
                    wins.append(store.use(T, {"same": T + 9}) == "ok")

                ts = [threading.Thread(target=go) for _ in range(16)]
                [t.start() for t in ts], [t.join() for t in ts]
                self.assertEqual(sum(wins), 1)

    def test_refuses_when_the_record_is_unavailable(self):
        R, a, *_ = setup()
        with tempfile.TemporaryDirectory() as d:
            used = Shared(os.path.join(d, "u.db"))
            used.path = os.path.join(d, "missing", "u.db")
            V = Resource("o", R.key.id, used=used)
            got = V.check(R.issue(a.id, T), [], [], request(a, "o", "read", 1, 1, T), T)
            self.assertEqual(got, "record unavailable")

    def test_request_for_one_server_fails_at_another_without_a_network(self):
        R, a, *_ = setup()
        L, q = R.issue(a.id, T), request(a, "o", "read", 1, "n", T, to="east")
        self.assertEqual(Resource("o", R.key.id, server="west").check(L, [], [], q, T), "server")
        self.assertEqual(Resource("o", R.key.id).check(L, [], [], q, T), "server")
        self.assertEqual(Resource("o", R.key.id, server="east").check(L, [], [], q, T), "ok")


class SignedChanges(unittest.TestCase):
    def setUp(self):
        self.R, self.A = Registry("o"), [Key() for _ in range(3)]
        self.O = Office(self.R, [k.id for k in self.A])
        self.maya, self.sam, self.agent, self.n = Key(), Key(), Key().id, 0
        self.do("enroll", self.A[:2], agent=self.agent, party=self.maya.id)

    def do(self, action, by, clock=T, **args):
        self.n += 1
        c = command("o", action, self.n, T, **args)
        self.O.do(c, [approve(k, c) for k in by], clock)
        return c

    def refused(self, *a, **k):
        before = copy.deepcopy(self.R.agents), len(self.O.log)
        with self.assertRaises(PermissionError):
            self.do(*a, **k)
        self.assertEqual((self.R.agents, len(self.O.log)), before)

    def test_ownership_change_needs_two_administrators(self):
        go = dict(agent=self.agent, party=self.sam.id)
        self.refused("change_owner", [], **go)
        self.refused("change_owner", [self.A[0]], **go)
        self.refused("change_owner", [self.A[0], self.A[0]], **go)
        self.refused("change_owner", [self.A[0], Key()], **go)
        self.refused("change_owner", [self.maya, self.sam], **go)
        self.do("change_owner", self.A[1:], **go)

    def test_administrator_cannot_help_approve_a_transfer_to_themselves(self):
        self.refused("change_owner", self.A[:2], agent=self.agent, party=self.A[0].id)

    def test_only_the_owner_accepts_and_only_for_the_current_change(self):
        old = self.R.epoch(self.agent)
        self.do("change_owner", self.A[:2], agent=self.agent, party=self.sam.id)
        ok = dict(
            agent=self.agent, party=self.sam.id, epoch=self.R.epoch(self.agent), powers={"p": 1}
        )
        self.refused("accept", self.A, **ok)
        self.refused("accept", [self.maya], **ok)
        self.refused("accept", [self.maya], **dict(ok, party=self.maya.id))
        self.refused("accept", [self.sam], **dict(ok, epoch=old))
        self.do("accept", [self.sam], **ok)
        self.assertEqual(self.R.issue(self.agent, T)["body"]["powers"], {"p": 1})

    def test_commands_cannot_be_repeated_altered_or_kept_for_later(self):
        c = self.do("change_owner", self.A[:2], agent=self.agent, party=self.sam.id)
        signed = [approve(k, c) for k in self.A[:2]]
        self.assertRaises(PermissionError, self.O.do, c, signed, T)
        self.assertRaises(PermissionError, self.O.do, dict(c, nonce="x"), signed, T)
        self.refused("change_of_control", self.A, clock=T + 31)
        other = command("another company", "change_of_control", "y", T)
        yes = [approve(k, other) for k in self.A]
        self.assertRaises(PermissionError, self.O.do, other, yes, T)
        self.refused("issue", self.A, agent=self.agent, clock=T)
        self.refused("__init__", self.A, name="x")
        self.refused("enroll", self.A, agent=self.agent, party=self.sam.id)
        for junk in (None, {}, [], "x", {"org": "o"}):
            self.assertRaises(PermissionError, self.O.do, junk, [], T)
            self.assertRaises(PermissionError, self.O.do, c, [junk], T)

    def test_log_shows_any_later_edit(self):
        self.do("change_owner", self.A[:2], agent=self.agent, party=self.sam.id)
        self.do("change_of_control", self.A[1:])
        log, head, ok = (
            self.O.log,
            self.O.head,
            lambda x: log_is_intact(x, self.O.head, self.R.key.id),
        )
        self.assertTrue(ok(log))
        self.assertFalse(ok(log[:-1]))
        self.assertFalse(ok(log[1:]))
        self.assertFalse(ok([log[1], log[0], log[2]]))
        edited = copy.deepcopy(log)
        edited[1]["command"]["args"]["party"] = "someone else"
        self.assertFalse(ok(edited))


class RandomDamage(unittest.TestCase):
    def test_altered_messages_never_work(self):
        rng, sam = random.Random(3), Key()
        R, a, kid, hid, _, l1, l2 = setup(guard={"pay": [sam.id]}, live=["pay"])
        L, P = R.issue(a.id, T), [R.proof(a.id, l1)]
        junk = [None, 1, -1, 10**400, float("nan"), "", "x", [], {}, True, b"x"]
        for n in range(3000):
            q = request(kid, "o", "pay", 5, n, T, detail="acme")
            good = [L, [l1], P, q, order(sam, "o", R.epoch(a.id), kid.id, "pay", 5, T + 9, "acme")]
            bad, spots = copy.deepcopy(good), []

            def walk(x):
                for i in list(x) if isinstance(x, dict) else range(len(x)):
                    spots.append((x, i))
                    if isinstance(x[i], (dict, list)):
                        walk(x[i])

            walk(bad)
            x, i = rng.choice(spots)
            x[i] = copy.deepcopy(rng.choice(junk))
            if bad != good:
                got = Resource("o", R.key.id, ask=R.current).check(*bad[:4], T, bad[4])
                self.assertNotEqual(got, "ok", bad)


if __name__ == "__main__":
    unittest.main()
