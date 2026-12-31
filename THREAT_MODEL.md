# Threat model

This covers the protocol in `PAPER.md` and the reference code in `protocol.py`. It was written by the author with AI tools and has not been independently reviewed.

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

"Tested" means a test in `test_protocol.py` covers it. "Proved" means a Coq theorem covers it in a model, not in the code. "Not covered" means a deployment must handle it.

| Type | Threat | Defense | Status |
|---|---|---|---|
| Spoofing | An agent uses another agent's delegation | The acting agent signs each exact request | Tested |
| Spoofing | Someone forges a lease or link | Ed25519 signatures, checked at every step | Tested |
| Spoofing | Someone poses as the owner when calling the registry | None in this code | **Not covered** |
| Tampering | A lease, link, or limit is edited | Signatures cover the whole message | Tested |
| Tampering | A helper is added to the list after acceptance | The lease carries a hash of the accepted list | Tested, proved |
| Tampering | One type of message is passed off as another | Each type is labeled before signing | By design |
| Repudiation | An owner denies accepting a power | The draft asks platforms to keep a record. This code keeps none | **Not covered** |
| Information disclosure | Someone reads agent names, powers, or amounts in transit | None. Messages are signed, not encrypted | **Not covered**, use TLS (Transport Layer Security) |
| Information disclosure | A membership proof hints at how many helpers exist | None | Accepted limit |
| Denial of service | Malformed or deeply nested messages crash the checker | Refused as invalid | Tested |
| Denial of service | Very long delegation chains use up processing time | At most 32 links and 64 proof steps | Tested |
| Denial of service | A flood of requests, or very large ones | None | **Not covered**, add rate and size limits |
| Denial of service | A false ownership change stops agents | None in this code | **Not covered**, needs strong authorization |
| Elevation of privilege | A helper raises its own limit | The smallest limit on the path applies | Tested, proved |
| Elevation of privilege | An undisclosed helper uses an old delegation | New random epoch, and proof of membership in the accepted list | Tested, proved |
| Elevation of privilege | A seller signs links for a future owner in advance | Epochs are random 128-bit values | Tested, proved |
| Elevation of privilege | An agent that has an owner is assigned to someone else | `assign` refuses if an owner exists | Tested |
| Elevation of privilege | A request is repeated on the same server | Recent requests are remembered | Tested |
| Elevation of privilege | A request is repeated on another server, or after a restart | None. It stays usable for about 30 seconds | **Not covered**, share the record of recent requests |
| Elevation of privilege | A blocked agent persuades an approved one to act for it | None | **Open problem** |
| Elevation of privilege | The previous owner kept a copy of an agent's key | None. The key must be replaced | **Not covered** |

## Before using this design in a real system

1. Add sign-in, authorization, and approval by two people for ownership changes.
2. Keep registry signing keys in protected hardware, and plan how to replace them.
3. Share the record of recent requests across servers.
4. Encrypt traffic, and limit request size and rate.
5. Keep an audit log that cannot be altered.
6. Remove the `skip` option from `Resource`. It turns checks off and exists only for testing.
7. Get an independent security review.
