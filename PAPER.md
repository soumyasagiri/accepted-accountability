# Delegrant: Selective Re-authorization of AI Agent Delegation Trees After a Change of Owner

**Technical report, version 0.9.** Not peer reviewed. Versions up to 0.4 were titled *Accepted Accountability*. Code, tests, and data are in this repository.

## Abstract

When the party answerable for an AI (artificial intelligence) agent changes, a new owner needs three things at once: old authority must end within a known time, helpers it was told about should resume without new keys, and helpers it was not told about must stay dead. Time-limited credentials provide the first. We show that two simple designs built on them each lose one of the other two, and present Delegrant, a protocol that provides all three. Each organization signs short leases that carry the powers its accountable party accepted and a hash commitment to the disclosed delegation links. Verification is offline. Under stated assumptions, stale authority ends within L + 2e for lease length L and clock error e, and no offline scheme that tolerates an outage of length T can guarantee less than T. The main safety theorems are machine-checked in Coq against an attacker who controls every agent. A Python implementation behaves as the theorems predict and checks a request in under 1.5 ms with eight levels of delegation.

## 1. Problem

Agent *a* belongs to Maya, or to a company being sold. It has delegated to helpers, which may have delegated further. Accountability then passes to Sam. Sam accepts some powers and is shown some helpers. The seller may have forgotten others, or may be hiding them.

**Goal G1, bounded staleness.** Authority from before the change ends within a known time, even at a resource that is offline.
**Goal G2, no hidden helpers.** A helper whose delegation Sam was not shown cannot act on the strength of that old delegation.
**Goal G3, no re-keying.** Disclosed helpers resume with the keys and links they already have, limited to the accepted powers.
**Goal G4, separate consent.** In a sale, access to each company's resources depends on that company's own acceptance.

## 2. Model and assumptions

Organizations *d* have signing keys and registries. A resource in *d* knows only *d*'s public key and its own clock.

- **A1.** Signatures cannot be forged, and the hash is collision resistant.
- **A2.** Every clock is within *e* of true time.
- **A3.** Registries are honest and protect their keys.
- **A4.** After acceptance, the previous owner no longer holds the private key of any accepted agent. If it does, that key must be replaced.

The attacker may keep every old lease and link, run hidden helpers, replay and reorder messages, and prepare links before the change.

## 3. Protocol

**Epoch.** On a change of owner, the registry draws a new random 128-bit epoch. A counter would not be enough: a seller could sign links for epoch *n + 1* before the sale.

**Lease.** `Sign_d(organization, agent, epoch, powers P, manifest root M, start, expiry)`, valid for at most *L*.

**Link.** `Sign_parent(parent, child, powers, {organization: epoch}, expiry)`. A link can only narrow powers.

**Manifest.** On acceptance, the registry builds a Merkle tree [3] over the disclosed links and places its root *M* in every new lease.

**Check.** The resource accepts a request for power *p* and amount *x* only if:

1. the lease is signed by its own organization, is for that organization, and is current;
2. each link is signed by the previous key and has not expired;
3. each link either carries the lease's epoch or has a valid membership proof against *M*;
4. *x* is no more than the smallest limit for *p* in the lease and every link;
5. the final key signed this exact request, recently, and it has not been seen before;
6. no message contains a field that the resource does not know. A resource cannot enforce a restriction that it does not understand.

**Continuity.** Before a change, a short list of powers and links can be named to run until a fixed time. It cannot revive a stopped power or raise a limit.

**Sale of a company.** The registry replaces one organization-wide epoch. Every agent record becomes stale when next read, so the change is a single write.

### Optional controls

The accountable party chooses the first four at acceptance, and the signed lease carries the choice. The others are set up by the operator or always on. They are tested, not part of the Coq model.

**Totals.** The limit in rule 4 applies to each request, so an agent can repeat a request that is within it. A total sets the most that may be used in any period of length *W*, summed over the agent and all its helpers. The resource checks and records the amount in one step, together with replay protection. The count survives key replacement and a change of owner. It needs one record shared by every resource that accepts the power, so it cannot be enforced by resources that have no contact with each other.

**Orders.** For a guarded power, the lease names a set of approver keys. A request also needs `Sign_approver(organization, epoch, acting agent, power, maximum, details, expiry, nonce)`, where the approver is not the acting agent. An order works once, and its details may not be blank. This limits the confused deputy problem [11]: a blocked helper can still ask, but it cannot produce the order. Guarded powers cannot be put on a continuity list.

**Live powers.** For a live power, the resource also asks the registry for the current epoch and limit, and refuses if there is no answer. Such a power stops as soon as the registry records the change, and is unavailable during an outage. Theorem 5 says that a single power cannot have both properties, so the choice is made per power.

**Key replacement.** The registry can move an agent to a new key and draw a new epoch. The lease lists the agent's earlier keys. A link signed by an earlier key is accepted only with a membership proof against *M*, never by epoch. Disclosed helpers therefore continue without change, while a copy of the old key can neither act nor make a usable link. This removes assumption A4 for the main agent.

**Reports.** When a resource refuses an undisclosed link whose signature is valid, it records the helper. The registry removes any that were disclosed and reports the rest.

**Shared record.** Used requests and orders can be kept in a common database. Alternatively, a request can name the one server it is for, which needs no network.

**Signed changes.** Ownership changes need signatures from two administrators, not counting the person receiving the agent. Acceptance needs the accountable party's signature and names the epoch. Accepted commands form a hash chain with a signed head.

## 4. Properties

Theorems 1 to 5 are checked in Coq in a symbolic model where signatures and hashes are perfect (`proofs/`). Two more results are checked there: disclosed helpers can always resume (Theorem 6), and epochs that can be guessed make the protocol unsafe (Theorem 7). The arguments below are for human readers. The probability in Theorem 2 is not part of the checked model.

**Theorem 1 (bounded staleness).** If the epoch changes at true time *t*, no request relying on an earlier lease is accepted after *t + L + 2e*.
*Proof.* Every earlier lease was issued no later than *t*, when the registry clock read at most *t + e*, so its expiry is at most *t + e + L*. A resource accepts only while its clock is at or before expiry. Its clock is at most *e* behind true time, so true time is at most *t + L + 2e*. ∎

**Theorem 2 (no hidden helpers).** Except with negligible probability, if a request under a lease with epoch *n* is accepted using a link made before *n* began, then that link was in the manifest the accountable party accepted.
*Proof.* Rule 3 allows two cases. If the link carries epoch *n*, its signer named a random 128-bit value before it was drawn, which happens with probability at most 2^-128 per guess. Otherwise it has a valid membership proof against *M*. If the link was not in the tree, that proof yields a hash collision, contradicting A1. Leaves and inner nodes use different prefixes, so one cannot be passed off as the other. ∎

**Theorem 3 (no amplification).** An accepted amount never exceeds the accepted limit in the lease or the limit in any link on the chain. *Proof.* Rule 4 takes the minimum over all of them, and A1 prevents altering any. ∎

**Theorem 4 (separate consent).** A resource in *d* accepts only requests backed by a lease from *d*. *Proof.* Rule 1 and A1. ∎

**Theorem 5 (an unavoidable tradeoff).** Suppose a resource keeps serving a valid agent through any outage of length *T*, with no contact with the registry. Then stale authority can last at least *T*.
*Proof.* Compare two runs with an outage starting at *t*. In one, nothing changes. In the other, the owner changes at *t*. The resource sees the same messages in both, so it behaves the same way. It must serve the agent until *t + T* in the first run, and therefore does so in the second. ∎

**Observation (requests made for others).** Suppose an approved agent may use a power on its own decision. Then no check at the resource can tell whether a blocked agent asked for the action.
*Argument.* In one run the approved agent decides alone. In the other, a blocked agent asks and it agrees. It sends the same signed message in both, so the resource answers the same way. Preventing this requires evidence from outside the agent, which is what an order provides. ∎

Together, Theorems 1 and 5 show that a longer lease buys tolerance of outages at the price of slower shutdown. The operator has to choose.

**Cost.** With *D* links and *k* disclosed links, a check needs *D + 2* signature verifications and at most *D* log2 *k* hashes. A sale costs one write for any number of agents. Renewals cost one signature per agent and organization per renewal period.

## 5. Evaluation

Run on two processor cores in Python with Ed25519 signatures. `python3 experiment.py` repeats everything.

**Staleness.** With L = 60 s and e = 5 s, the bound is 70 s. Over 2,000 trials with random clock errors, plus forced worst cases, the longest stale acceptance was 69.99 s. There were no violations.

**Hidden helpers.** 200 helpers, of which 40 were not disclosed. The new owner accepted the agent. The outcome follows from the design; the test confirms that the code does it.

| Design | Disclosed helpers that resumed | Hidden helpers that came back |
|---|---|---|
| Lease carries powers only | 160 of 160 | **40 of 40** |
| Lease also requires new links | **0 of 160** | 0 of 40 |
| Delegrant | 160 of 160 | 0 of 40 |

The first two are our own simplified comparison designs, not implementations of published systems.

**Speed.** Median check time and message size:

| Helpers deep | New links | Old links, 1,000 disclosed |
|---|---|---|
| 1 | 0.34 ms, 1.0 kB | 0.37 ms, 1.9 kB |
| 4 | 0.67 ms, 2.3 kB | 0.72 ms, 5.3 kB |
| 8 | 1.11 ms, 3.9 kB | 1.26 ms, 9.9 kB |

**Sale.** One write took under 5 microseconds with 100, 1,000, and 10,000 agents, and left none with usable powers. This measures memory, not a replicated database.

**Ablation.** Sixteen attacks are each refused for the expected reason. Removing any one check lets the matching attack succeed.

## 6. Limitations

- **Cooperating helpers.** A hidden helper can still ask a disclosed one to act for it, directly or by leaving instructions in a shared file, ticket, or record. Orders close this for guarded powers, unless the approver is also misled. Unguarded powers remain open.
- **Simulation only.** The helpers in the evaluation are simulated. Nothing here measures how often the problem occurs in deployed systems.
- **Repeated use.** Without a total, an accepted limit bounds each request and not their sum.
- **Copied keys.** A copied agent key works until it is replaced, and copying cannot be detected. A copied helper key needs a new delegation.
- **Disclosure is not understanding.** The manifest shows what the new owner was told, not that they read it.
- **Work in progress.** Requests accepted before the change may finish later in other systems.
- **Trust in registries.** A compromised registry can issue any lease for its own organization.
- **Privacy.** Membership proofs reveal the approximate number of disclosed links.
- **Gap between proof and code.** The proofs cover a model, not `protocol.py` itself. They leave out signed requests, replay protection, the continuity list, the single-write company sale, and the optional controls, which are covered by tests only.
- **Replay across servers.** The default record of used requests is kept in one server's memory. Deployments with several servers must turn on the shared record or name a server in each request.
- **Access to the registry.** `office.py` checks signatures on changes, but the registry behind it is an ordinary object in the same program. A deployment must make the office the only way in, protect the keys, and store the log elsewhere.
- **Maturity.** This is single-process research code. It has had no independent security review.

## 7. Related work

**Leases** bound staleness in distributed caches [1]. **Macaroons** [2] and similar tokens narrow delegated authority offline. **Heartbeat-Bound Hierarchical Credentials** [4] already make all descendants of an agent expire within a bounded window using only a cached key and a clock; Theorem 1 is a result of that kind, not a new one. **Root-scoped quiescence** [5] certifies that no work remains under a retired authorization root, and complements this work on requests in progress. **VERA** [6] works out which agents lose authority when one delegation is withdrawn from a shared graph.

Those systems address how authority ends. This report addresses how it *restarts* under a different owner: which powers, which helpers, and with whose consent. The closest description we found is a practitioner article on transferring agent ownership [8]. It has the new owner accept the agent's operating envelope against a hash of a dependency snapshot, and reauthorizes each retained capability and delegate grant. Separate acceptance by the new owner is therefore not new here. What we did not find elsewhere is disclosed helpers resuming with the keys and links they already have, checked offline by each resource against the accepted list. Our search was not exhaustive.

**Bounded Agents** [9] carries the chain of principals through delegated work and narrows scope at each hop. **Succession Receipts** [10] are signed evidence that authority passed from one agent to another, rather than from one accountable owner to another.

## References

1. C. Gray, D. Cheriton, *Leases: An Efficient Fault-Tolerant Mechanism for Distributed File Cache Consistency*, SOSP, 1989.
2. A. Birgisson et al., *Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud*, NDSS, 2014.
3. R. Merkle, *A Digital Signature Based on a Conventional Encryption Function*, CRYPTO, 1987.
4. *Heartbeat-Bound Hierarchical Credentials: Cryptographic Revocation for AI Agent Swarms*, arXiv:2605.20704, 2026.
5. *Authorization Revocation for Long-Running AI Agents: Root-Scoped Quiescence under Delegation and Asynchronous Execution*, arXiv:2609.21284, 2026.
6. *VERA: Authority-Preserving Edge Revocation for Federated AI-Agent Workflows*, arXiv:2608.30091, 2026.
7. J. Saltzer, M. Schroeder, *The Protection of Information in Computer Systems*, Proceedings of the IEEE, 1975.
8. *Transfer AI Agent Ownership Without Orphaned Workflows*, makeyouragent.ai, October 2026. https://makeyouragent.ai/blog/ai-agent-ownership-transfer-active-workflows
9. X. Muruaga, *Bounded Agents: Delegation Security for Multi-Agent AI Systems*, arXiv:2608.15888, 2026.
10. *Succession Receipts: Portable Signed Evidence of Authority Succession Between Autonomous Agents*, Internet-Draft draft-sabey-succession-receipts-02, 2026.
11. N. Hardy, *The Confused Deputy (or why capabilities might have been invented)*, ACM SIGOPS Operating Systems Review, 1988.
