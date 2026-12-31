# Non-Human Identity Delegation

**Safe handover when an AI agent's owner changes.** Previously named Accepted Accountability.

**When an AI (artificial intelligence) agent changes hands, it should keep only the powers its new owner agreed to.**

This repository contains a protocol that enforces that rule, a paper, machine-checked proofs of the design, and a draft standard. It is research code. It has had no outside review and should not be used in production.

## Try the live demo

**[Open the interactive demo](https://soumyasagiri.github.io/non-human-identity-delegation/)**. It runs in the browser, on a phone or a computer, with nothing to install. Change the owner, choose a handover policy, and open any agent key to see why it is allowed or denied.

[![Agent access review demo: a table of agent keys with an allowed or denied decision for each, and the checks behind one decision](demo.png)](https://soumyasagiri.github.io/non-human-identity-delegation/)

An AI agent is one kind of non-human identity: an identity used by software rather than by a person.

The proposal is also published as an individual [Internet-Draft](https://datatracker.ietf.org/doc/draft-sagiri-agent-accepted-accountability/).

## The problem

Maya builds an agent that can pay suppliers up to $50,000. It passes work to other agents. Then Maya leaves, and the system lists her manager, Sam, as the new owner.

- Sam is now responsible for a $50,000 limit nobody showed him.
- Sam was told about some of the helper agents, but not all of them.
- Every old key still works.

The same happens when a company is sold, with many more agents, and with a seller who may have reasons not to mention some of them.

## What the protocol does

![Diagram: Maya leaves, the agent's powers stop, and Sam accepts powers and a list of 160 of its 200 helper agents. Approving the agent only: all 200 work again, including the 40 missing from the list. Re-approving every helper: none work until each is approved. Non-Human Identity Delegation: the 160 on the list work again and the other 40 stay blocked.](handover.png)

Maya, Sam, and the 200 helpers are a simulation. The first two designs are simplified versions written for comparison; `PAPER.md` has the details.

1. **All powers stop** when the owner changes, except a short list that can run until a fixed time.
2. **The new owner accepts powers one by one,** each with a limit.
3. **Helpers the new owner was shown resume** with the keys they already have.
4. **Helpers the new owner was not shown stay blocked,** even at a service that is offline.

Shutting down a group of agents within a time limit has been done before (see Related work in `PAPER.md`). The contribution here is the restart: bringing back only what the new owner was shown and accepted.

## What it does not do

- It does not discover hidden agents. It stops their old keys from working.
- It does not stop a hidden agent from asking an approved one to act for it.
- It cannot shut everything down instantly if services must also keep working through an outage. No offline design can; `PAPER.md` proves it.
- It does not help if the previous owner kept a copy of an agent's private key. That key must be replaced.

## What has been checked

| Claim | How |
|---|---|
| Old authority ends within the lease length plus twice the clock error | Proved in Coq; measured |
| Undisclosed helpers cannot use old delegations | Proved in Coq; tested |
| Disclosed helpers can resume | Proved in Coq; tested |
| Predictable epochs would be unsafe | Proved in Coq |
| Signed requests, replay protection, continuity list, one-write company sale | Tested only |
| The Python code matches the proved model | Not proved |

## Run it

Python 3 is required.

    pip install -r requirements.txt
    python3 -m unittest test_protocol
    python3 experiment.py
    python3 model.py

The first command runs eleven attacks, then removes each defense in turn and confirms that its attack succeeds. The second repeats the measurements in the paper. The third checks a simplified version of the rule on every sequence of up to five events.

To check the proofs, install Coq 8.18, go to `proofs/`, and run `coqc Accountability.v`.

## Contents

- `demo.html`: source of the [live demo](https://soumyasagiri.github.io/non-human-identity-delegation/)
- `handover.png`: the diagram above
- `PAPER.md`: protocol, theorems, measurements, limitations, related work
- `protocol.py`: reference implementation
- `proofs/`: Coq model and proofs
- `draft/`: latest version of the individual Internet-Draft, not an adopted standard. Earlier versions are on the IETF site.

## Contributing

Corrections and counterexamples are welcome. See `CONTRIBUTING.md`.

AI tools were used to help develop the text, code, and proofs. The author is responsible for the content.

## License

Apache License 2.0. See `LICENSE`.
