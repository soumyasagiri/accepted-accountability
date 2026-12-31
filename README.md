# Delegrant

**Non-human identity delegation when an AI agent's owner changes.** The name joins *delegate* and *grant*: delegated powers stop, and the new owner grants them again. Previously named Accepted Accountability.

**When an AI (artificial intelligence) agent changes hands, it should keep only the powers its new owner agreed to.**

This repository contains a protocol that enforces that rule, a paper, machine-checked proofs of the design, and a draft standard. It is research code. It has had no outside review and should not be used in production.

## What Delegrant is

Delegrant is a set of rules for what happens to an AI agent when the person responsible for it changes. The old access stops, and the new owner decides what comes back.

It is a protocol, not a product: a set of steps that different systems can agree to follow and build into their own software.

**Want something to run today?** The [Delegrant tool](https://github.com/soumyasagiri/delegrant) applies the same rule to AI agents in your repositories, pipelines, and Kubernetes manifests.

## Try the live demo

**[Open the interactive demo](https://soumyasagiri.github.io/non-human-identity-delegation/)**. It runs in the browser, on a phone or a computer, with nothing to install. Change the owner, choose a handover policy, and open any agent key to see why it is allowed or denied.

[![Agent access review demo: a table of agent keys with an allowed or denied decision for each, and the checks behind one decision](demo.png)](https://soumyasagiri.github.io/non-human-identity-delegation/)

An AI agent is one kind of non-human identity: an identity used by software rather than by a person.

The proposal is also published as an individual [Internet-Draft](https://datatracker.ietf.org/doc/draft-sagiri-agent-accepted-accountability/).

## The problem

Maya builds an AI agent that can pay suppliers up to $50,000. It passes work to 200 smaller helper agents. Maya leaves, and her manager, Sam, becomes the owner. If the system updates only the owner's name:

- Sam is now responsible for a $50,000 limit that he was never shown.
- Sam was told about 160 of the helpers, but not the other 40.
- Every old key still works.

The same happens when a company is sold, with many more agents, and with a seller who may have reasons not to mention some of them.

## What the protocol does

![Diagram: Maya leaves, the agent's powers stop, and Sam accepts powers and a list of 160 of its 200 helper agents. Approving the agent only: all 200 work again, including the 40 missing from the list. Re-approving every helper: none work until each is approved. Delegrant: the 160 on the list work again and the other 40 stay blocked.](handover.png)

Maya, Sam, and the 200 helpers are a simulation. The first two designs are simplified versions written for comparison; `PAPER.md` has the details.

1. **Stop.** When the owner changes, the agent's old access runs out, within 70 seconds in the test setup. A short list of urgent tasks can continue until a fixed time.
2. **Show.** The new owner sees the agent's powers and a list of its helpers.
3. **Approve.** The new owner accepts each power separately, with a limit for each use, such as "pay suppliers, up to $1,000 at a time". An optional total covers all uses together.
4. **Resume.** Helpers on the list can work again without new delegations. Replace any key that the previous owner could have copied. The others stay blocked.
5. **Check.** Each service verifies this itself on each request, even when it cannot reach the main system.

Shutting down a group of agents within a time limit has been done before (see Related work in `PAPER.md`). The contribution here is the restart: bringing back only what the new owner was shown and accepted.

## Who it is for

These people are made up. They show who would meet this problem at work, and which part of the protocol applies to them.

| Person | Situation | What the protocol gives them | What they still have to do |
|---|---|---|---|
| **Maya**, engineer who is leaving | On her last day, a payments agent she built is still running. | A place to name the few tasks that may keep running until a fixed time. | List the helper agents before she goes. The protocol cannot find ones she forgets. |
| **Sam**, her manager and the new owner | He becomes responsible for an agent he did not build. | He accepts each power separately, and can set the payment limit at $1,000 instead of $50,000. | Read the list. A signature does not prove that he understood it. |
| **Priya**, identity and access engineer | She has to end the old access without breaking work that Sam approved. | Helpers on Sam's list resume with the keys they already have. The others stay blocked. | Choose the lease length. A longer one survives longer outages but takes longer to shut off. |
| **Luis**, runs the DNS (Domain Name System) service that agents update | His service must decide on each request, even when it cannot reach the identity system. | Each request carries what his service needs to check it locally. | Keep the service's clock accurate and run the check on every request. |
| **Elena**, security lead at a company buying another | The seller's agents arrive with the sale, and the seller's list may be incomplete. | One change stops the powers of all the seller's agents, apart from any named to continue. Unlisted helpers cannot use their old delegations. | Replace any agent key the seller may have copied. |

## Message formats

Delegrant does not define a new delegation chain. It is a check that works beside existing ones: it adds a signed record of what the new owner accepted. The [Internet-Draft](https://datatracker.ietf.org/doc/draft-sagiri-agent-accepted-accountability/) defines the messages, based on JSON Web Tokens (JWT) and Demonstrating Proof of Possession (DPoP), with the order of checks and the error codes.

`http/` has 72 test cases and two verifiers for them, one in Python and one in JavaScript. Both give the expected result for every case. They are for testing the format, not for production.

    python3 http/run_vectors.py
    node http/verify.mjs

## Optional controls

The owner chooses the first five when accepting an agent. Reports are always on. The company running the system sets up the last two. Each narrows a gap in the basic protocol, and each has a limit.

| Gap | Control | What still remains |
|---|---|---|
| Many payments, each within the limit | **Totals.** The owner sets the most that may be used in a period, such as $5,000 a day, counted across the agent and all its helpers | Services must share one record. If it cannot be reached, those powers stop |
| A blocked helper asks an approved one to act for it | **Orders.** The owner names people or services who must sign each use of a risky power. The order fixes the agent, power, amount, and details, and works once. Blank details are refused | Powers without this rule, and an approver who is tricked |
| Access should end at once, not within 70 seconds | **Live powers.** Services confirm these with the registry on every use | Live powers stop working if the registry cannot be reached |
| The previous owner kept a copy of the agent's key | **Key replacement.** The agent gets a new key. Helpers the owner was shown keep working, and the old key can no longer act or delegate | Copies of a helper's own key. Give that helper a new delegation instead |
| An approved agent creates new helpers the owner never sees | **Closed list.** A new helper works only after the registry records it. Defined in the message formats (`http/`) and not in `protocol.py` | Each new helper needs a call to the registry |
| Unlisted helpers | **Reports.** When an unlisted helper tries an old delegation, it is blocked and recorded for the owner | Helpers that never try |
| One request used on two servers | **Shared record** of used requests, or a request that names its one server | The shared record needs a common database. Requests that name a server do not |
| Someone else changes the owner | **Signed changes** (`office.py`). Two administrators must sign a transfer, only the new owner can accept, and every change goes into a log that shows later edits | Two dishonest administrators working together |

## What it cannot do

- **Find a hidden agent that stays silent.** Its old keys stay blocked, but the owner will not hear about it.
- **Stop an approved agent from misusing a power it may use alone.** The service sees the same request whether or not a blocked agent asked for it. Orders are the answer for risky powers.
- **Stop access at once and also keep working through an outage.** `PAPER.md` proves that no design can do both for the same power. An owner can choose for each one.
- **Know that a key was copied.** Replace it whenever the previous owner could have had it.

## What has been checked

| Claim | How |
|---|---|
| Old authority ends within the lease length plus twice the clock error | Proved in Coq; measured |
| Undisclosed helpers cannot use old delegations | Proved in Coq; tested |
| Disclosed helpers can resume | Proved in Coq; tested |
| Predictable epochs would be unsafe | Proved in Coq |
| Signed requests, replay protection, continuity list, one-write company sale | Tested only |
| Totals, orders, live powers, key replacement, closed list, reports, shared record, signed changes | Tested only |
| The Python code matches the proved model | Not proved |

Results from the latest version, which you can repeat with the commands below:

- **Tests:** all 42 pass.
- **Deliberate breaks:** the code was broken in 50 ways, one at a time, and the tests noticed all 50.
- **Altered messages:** none of 400,000 randomly altered messages was accepted.
- **Handover:** the 160 helpers on the list came back, and the 40 missing from it stayed blocked.
- **Old access:** it ended within 69.99 seconds at most in 2,000 trials, against a limit of 70.

These results come from the author's own testing, not an outside review.

## Run it

Python 3 is required.

    pip install -r requirements.txt
    python3 -m unittest test_protocol test_controls
    python3 experiment.py
    python3 model.py
    python3 stress.py

The first command runs 16 attacks, then removes each defense in turn and confirms that its attack succeeds. It also tests the optional controls. The second repeats the measurements in the paper. The third checks a simplified version of the rule on every sequence of up to five events. The fourth sends the altered messages and makes the deliberate breaks.

To check the proofs, install Coq 8.18, go to `proofs/`, and run `coqc Accountability.v`.

## Contents

- `demo.html`: source of the [live demo](https://soumyasagiri.github.io/non-human-identity-delegation/)
- `handover.png`: the diagram above
- `PAPER.md`: protocol, theorems, measurements, limitations, related work
- `THREAT_MODEL.md`: threats, defenses, tests, and what a deployment must add
- `protocol.py`: reference implementation of the protocol, with its own simpler encoding
- `office.py`: signed ownership changes and the change log
- `http/`: message formats from the Internet-Draft, test cases, and two verifiers
- `stress.py`: altered messages and deliberate breaks
- `proofs/`: Coq model and proofs
- `draft/`: individual Internet-Draft, not an adopted standard. Version 06 is the newest here. Posted versions are on the IETF site.

## Contributing

Corrections and counterexamples are welcome. See `CONTRIBUTING.md`.

AI tools were used to help develop the text, code, and proofs. The author is responsible for the content.

## Credit and reuse

Created by [Soumya Sagiri](https://github.com/soumyasagiri).

You may use, change, and share this work under the Apache License 2.0. If you redistribute it or a modified version, the license requires you to keep the copyright and attribution notices, include the license, carry forward the attribution in [`NOTICE`](NOTICE), and mark the files you changed.

If you use this in a product, paper, or talk, please cite it using [`CITATION.cff`](CITATION.cff).

## License

Apache License 2.0. See `LICENSE`.
