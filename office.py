# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/non-human-identity-delegation
"""Access control for the registry. Research code, not for production.

Every change is a signed command. Administrators approve ownership changes together, and only the
accountable owner can accept powers. An owner is identified by a public key. Each accepted command is added
to a log in which every entry contains the hash of the one before it, and the latest hash is signed.
"""

import json, threading
from protocol import H, Memory, enc, used_key, valid

ADMIN = ("enroll", "change_owner", "assign", "change_of_control")


def command(org, action, nonce, clock, **args):
    return dict(org=org, action=action, nonce=nonce, time=clock, args=args)


def approve(key, cmd):
    return dict(by=key.id, sig=key.sign("command", cmd)["sig"])


class Office:
    def __init__(self, registry, admins, need=2, window=30, used=None):
        if not 1 <= need <= len(set(admins)):
            raise ValueError("not enough administrators")
        self.registry, self.admins, self.need, self.window = registry, set(admins), need, window
        self.used, self.log, self.lock = used or Memory(), [], threading.Lock()
        self.head = self._seal("")

    def _seal(self, last):
        return self.registry.key.sign("log head", dict(entries=len(self.log), last=last))

    def do(self, cmd, approvals, clock):
        """Applies a command, or raises PermissionError and changes nothing."""
        with self.lock:
            try:
                signed = [a for a in approvals if self._signed(cmd, a)]
                last = self.head["body"]["last"]
                entry = json_copy(dict(previous=last, time=clock, command=cmd, approvals=signed))
                seal = H(
                    enc("log", entry)
                ).hex()  # fails here, before any change, if not recordable
                self._check(cmd, {a["by"] for a in signed}, clock)
                args = {k: v for k, v in entry["command"]["args"].items() if k != "epoch"}
                getattr(self.registry, cmd["action"])(**args)
            except (KeyError, TypeError, ValueError, AttributeError, OverflowError, RecursionError):
                raise PermissionError("malformed command") from None
            self.log.append(entry)
            self.head = self._seal(seal)

    @staticmethod
    def _signed(cmd, a):
        return valid("command", dict(body=cmd, sig=a["sig"]), a["by"])

    def _check(self, cmd, signers, clock):
        def no(bad, why):
            if bad:
                raise PermissionError(why)

        args, action = cmd["args"], cmd["action"]
        no(cmd["org"] != self.registry.name, "wrong organization")
        no(not abs(clock - cmd["time"]) <= self.window, "command is too old or too new")
        if action == "accept":
            no(args["party"] not in signers, "the owner must sign")
            no(args["epoch"] != self.registry.epoch(args["agent"]), "the owner has changed since")
        elif action in ADMIN:
            # the person receiving an agent does not count toward approving the transfer
            no(
                len((signers & self.admins) - {args.get("party")}) < self.need,
                "not enough approvals",
            )
            no(action == "enroll" and args["agent"] in self.registry.agents, "already enrolled")
        else:
            no(True, "unknown action")
        once = used_key("command", cmd["org"], cmd["nonce"])
        no(self.used.use(clock, {once: clock + 4 * self.window}) != "ok", "already used")


def json_copy(x):
    return json.loads(json.dumps(x))


def log_is_intact(log, head, registry_id):
    """Detects edited, removed, or reordered entries, given the latest signed head."""
    last = ""
    for entry in log:
        if entry["previous"] != last:
            return False
        last = H(enc("log", entry)).hex()
    return valid("log head", head, registry_id) and head["body"] == dict(
        entries=len(log), last=last
    )
