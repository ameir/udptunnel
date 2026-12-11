# Security policy

udptunnel is a **cleartext** tunnel. It provides no encryption, no integrity
protection, and no strong authentication. Its client "secrets" are sent in the
clear and matched as plain strings. Read the
[Security model and limitations](README.md#security-model-and-limitations)
section before deploying it, and run a secure protocol such as SSH inside the
tunnel.

## Supported versions

Only the latest tagged release receives fixes. There is no long-term-support
branch.

## Reporting a vulnerability

If you believe you have found a security issue, **do not open a public issue**.
Instead, contact the maintainer privately. If the repository has a GitHub
"Security" tab with private vulnerability reporting enabled, use that.
Otherwise, email the address listed in the repository's commit metadata or
open a minimal placeholder issue that says only that you have a private report,
without details, and wait to be contacted.

Please include:

* a description of the issue and its impact;
* the version/commit you tested;
* a reproduction, if one is practical.

## Scope

Things that are in scope:

* a way to write into or read from a tunnel device without authenticating;
* a spoofed-source or off-path injection that bypasses the challenge logic;
* a way to learn allow-list membership, exhaust resources, or use the server
  as a reflector through the unauthenticated `auth|` path;
* a crash or resource exhaustion reachable from the network;
* address-pool or session bookkeeping bugs that let one client act as another.

Things that are **by design** and not vulnerabilities:

* cleartext traffic and cleartext secrets;
* an on-path attacker being able to read, modify, or block traffic;
* a host with a valid secret being able to authenticate (that is what a secret
  does);
* the daemon requiring root/`CAP_NET_ADMIN`.

See [ISSUES.md](ISSUES.md) for known limitations and the precise guarantees.
