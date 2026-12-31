# Threat model

This covers the protocol in `PAPER.md` and the reference code in `protocol.py` and `office.py`. It was written by the author with AI tools and has not been independently reviewed.

It uses STRIDE: spoofing, tampering, repudiation, information disclosure, denial of service, and elevation of privilege.

## What is protected

- The powers and limits the accountable owner accepted
- The list of helper agents that owner was shown
- The time by which old access must end

## Who is trusted

| Party | Trusted to |
|---|---|
| Registry of each organization | Issue honest leases and protect its signing key |
| Service that checks requests | Run every check and keep its clock within the allowed error |
| Accountable owner | Decide what to accept |
| Agents and helpers | Nothing. Any of them may be hostile |
| Previous owner or seller | Nothing. They may hide helpers and keep old leases and links |
| Network | Nothing. Messages may be copied, delayed, or reordered |

## Threats

"Tested" means a test in `test_protocol.py` or `test_controls.py` covers it. "If turned on" marks an optional control. "Proved" means a Coq theorem covers it in a model, not in the code. "Not covered" means a deployment must handle it.

| Type | Threat | Defense | Status |
|---|---|---|---|
| Spoofing | An agent uses another agent's delegation | The acting agent signs each exact request | Tested |
| Spoofing | Someone forges a lease or link | Ed25519 signatures, checked at every step | Tested |
| Spoofing | Someone poses as the owner when calling the registry | `office.py`: changes need two administrators, acceptance needs the owner's signature | Tested, if turned on |
| Tampering | A lease, link, or limit is edited | Signatures cover the whole message | Tested |
| Tampering | A helper is added to the list after acceptance | The lease carries a hash of the accepted list | Tested, proved |
| Tampering | One type of message is passed off as another | Each type is labeled before signing | By design |
| Repudiation | An owner denies accepting a power | `office.py` keeps the owner's signed acceptance in a log that shows later edits | Tested, if turned on |
| Information disclosure | Someone reads agent names, powers, or amounts in transit | None. Messages are signed, not encrypted | **Not covered**, use TLS (Transport Layer Security) |
| Information disclosure | A membership proof hints at how many helpers exist | None | Accepted limit |
| Denial of service | Malformed or deeply nested messages crash the checker | Refused as invalid | Tested |
| Denial of service | Very long delegation chains use up processing time | At most 32 links and 64 proof steps | Tested |
| Denial of service | A flood of requests, or very large ones | None | **Not covered**, add rate and size limits |
| Denial of service | A false ownership change stops agents | Two administrators must sign | Tested, if turned on |
| Elevation of privilege | A helper raises its own limit | The smallest limit on the path applies | Tested, proved |
| Elevation of privilege | Many requests, each within the limit, add up to a large amount | Totals over a period, shared by the agent and its helpers | Tested, if turned on |
| Elevation of privilege | A request, lease, or link carries an extra field that no check looks at | Messages with unknown fields are refused | Tested |
| Elevation of privilege | An approver signs an order without seeing who is paid | Orders with blank details are refused | Tested |
| Elevation of privilege | An undisclosed helper uses an old delegation | New random epoch, and proof of membership in the accepted list | Tested, proved |
| Elevation of privilege | A seller signs links for a future owner in advance | Epochs are random 128-bit values | Tested, proved |
| Elevation of privilege | An agent that has an owner is assigned to someone else | `assign` refuses if an owner exists | Tested |
| Elevation of privilege | A request is repeated on the same server | Recent requests are remembered | Tested |
| Elevation of privilege | A request is repeated on another server, or after a restart | Shared record of used requests, or a request that names its server | Tested, if turned on |
| Elevation of privilege | A blocked agent persuades an approved one to act for it | Orders: guarded powers need a single-use approval signed by a named key | Tested, if turned on. **Open** for other powers |
| Elevation of privilege | An approver is tricked into signing an order | None. The order shows the agent, power, amount, and details | **Not covered** |
| Elevation of privilege | Old access is used in the seconds before it runs out | Live powers are confirmed online for each use | Tested, if turned on |
| Elevation of privilege | Two administrators work together dishonestly | None. The log shows who signed | **Not covered** |
| Elevation of privilege | The previous owner kept a copy of a helper's key, and that helper is approved | Replace the helper's key and delegation | **Open** until replaced |
| Elevation of privilege | An approved agent creates helpers the new owner never sees | Closed list, in the message formats | Tested in `http/`, if turned on |
| Elevation of privilege | The previous owner kept a copy of an agent's key | Key replacement at acceptance | Tested, if turned on |

## Before using this design in a real system

1. Turn on the optional controls: signed changes, the shared record, totals, orders and live powers for anything risky, and key replacement.
   Services must act only on what the signed request says.
2. Make `office.py` the only way to reach the registry, and give administrators strong sign-in.
3. Keep signing keys in protected hardware, and plan how to replace them.
4. Protect the online check for live powers with TLS, so that nobody can fake an answer.
5. Encrypt traffic, and limit request size and rate.
6. Send the log and its signed head to separate storage.
7. Remove the `skip` option from `Resource`. It turns checks off and exists only for testing.
8. Get an independent security review.
