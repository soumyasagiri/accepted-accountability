# Accepted Accountability

**Your coworker quit. Their AI (artificial intelligence) agent now belongs to you. Did you agree to that?**

> **Status:** an idea for discussion, with a working research protocol, a technical paper, and an individual Internet-Draft. It is not a standard or a product.

## Meet the characters

| Who | What happens to them |
|---|---|
| **Maya** | Built an agent that pays suppliers, then left |
| **Sam** | Maya's manager. The system made him the new owner |
| **The Agent** | Still paying suppliers, under limits Sam has never seen |

## The story

Maya leaves on Friday. On Monday, the system lists Sam as the agent's owner. Problem solved?

Not really. Sam didn't choose this. He doesn't know the agent can send $50,000 without asking. If something goes wrong, his name is on it.

**The system changed the name. Nobody made a decision.**

Now make it bigger. One company buys another. On closing day, hundreds of agents change hands at once. Some still reach into the seller's systems. Who is each one working for?

## The idea

Think of renting out a house you just inherited. You don't automatically agree to every promise the last owner made. You look at each one and decide.

**When an agent gets a new owner, each of its powers stops until that owner says yes.**

- **Yes, one at a time:** "It may read invoices. It may not pay them."
- **A short safety list:** payroll can keep running for a few days, so nothing important breaks.
- **Silence means stop:** if nobody answers, every power ends when the safety list runs out.

## The hard part: the helpers nobody mentioned

Maya's agent didn't work alone. It gave jobs to other agents, and some of those did the same. Sam was told about 160 of them. There are 200.

- **Bring everything back,** and 40 strangers have keys to the building.
- **Shut everything down,** and 160 useful helpers must be set up again.

This project does neither. **Helpers Sam was told about wake up. The others stay locked out.** In our tests, all 160 came back and none of the hidden 40 did, even at a service that was offline and couldn't ask anyone.

`PAPER.md` explains how, with attacks and measurements. The main safety claims are proven in `proofs/` and checked by a computer, against an attacker who controls every agent.

## What about the obvious objections?

- **"This will break the business."** That is why the safety list exists. You choose what keeps running, and for how long.
- **"People will click yes without reading."** Some will. But the record then shows who agreed to what.
- **"We already review access."** Reviews look back at access that continues by default. This changes the default.

## Try it

You need Python 3. The protocol also needs the `cryptography` package. Run these inside the `accepted-accountability` folder, one at a time.

Attack the protocol, then remove each defense to confirm its attack gets in:

    python3 -m unittest test_protocol

Repeat the measurements:

    python3 experiment.py

Check the basic rule:

    python3 model.py

This last one tries all 271,453 possible event sequences up to five steps long and checks that no power is ever used without a yes or a valid place on the safety list. It then shows the common shortcut failing after one step.

---

# The technical part

**Rule.** Let *n* be the current epoch, which increases with each change of accountable party. Power *p* is usable only if:

    usable(p, n) = accepted(p, n)  OR  ( usable(p, n-1 at its end) AND p in continuity(n) AND not expired AND not declined )

**Consequences.** If nobody responds, every power stops when continuity expires. A series of changes cannot revive a power that had already stopped.

**How it is checked.** The implementation keeps only current state. The rule is written separately and reads the full history. The two are compared on every sequence. With E event types and length L, that is O(E^L) sequences, so this is a bounded check, not a proof for all lengths.

**Limits.** The model has one agent, two parties, and two powers. It does not cover credentials the agent holds for other systems, or work another system has already accepted.

The full text is in `draft/`.

## References

1. J. Saltzer, M. Schroeder, *The Protection of Information in Computer Systems*, Proceedings of the IEEE, 1975. (Safe defaults.)
2. A. Hagstrom, S. Jajodia, F. Parisi-Presicce, D. Wijesekera, *Revocations: A Classification*, IEEE Computer Security Foundations Workshop, 2001.

## License

Apache License 2.0. See `LICENSE`.
