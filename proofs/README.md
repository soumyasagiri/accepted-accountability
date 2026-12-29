# Machine-checked proofs

Checked with Coq 8.18. Run inside this folder:

    coqc Accountability.v

It prints `Closed under the global context` six times, meaning no theorem rests on an unproven axiom.

| Theorem in the file | In plain words |
|---|---|
| `bounded_staleness` | Old authority ends within the lease length plus twice the clock error |
| `no_hidden_helpers` | A helper from before the change works only if the new owner was shown it |
| `every_use_was_accepted` | Every action traces to a yes from the right company, by the right owner, within the limit |
| `disclosed_helpers_resume` | Known helpers do come back, so the design is not safe just by refusing everything |
| `outage_tradeoff` | Any offline design that survives an outage can be out of date for as long |
| `guessable_epochs_are_unsafe` | With predictable owner labels, a seller can plant a hidden helper |

The attacker may control every agent and sign any delegation at any time.

## What is not proven

- That `protocol.py` matches this model line by line. The link between them is by reading and by tests.
- Signatures and hashes are assumed perfect, and random epochs are assumed impossible to guess.
- Not modelled: signed requests, replay protection, the continuity list, and the single-write company sale. Tests cover these.
- A sale is modelled as separate changes, one per agent.
