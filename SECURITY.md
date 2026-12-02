# Security policy

KeysGateway holds and releases encryption keys, so we treat security reports as our highest priority.

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a security problem.**

Report it privately through GitHub:
[Report a vulnerability](https://github.com/Allied-Bits-Ltd/KeysGateway/security/advisories/new)
(the **Security** tab of the repository, then **Report a vulnerability**).

Please include:

- the affected version or commit, and the deployment (container image, NuGet packages, operating system);
- the affected interface (KMIP, Vault API, health endpoint, admin commands, a cloud backend, a store);
- steps to reproduce, or a proof of concept, and the impact you expect.

Never include real key material, secret values, tokens, or cloud credentials in a report. Use test keys and
placeholders.

## What to expect

- We acknowledge a report within **3 business days**.
- We send a first assessment (accepted or not, and the severity) within **10 business days**.
- We keep you informed while we work on a fix, agree a disclosure date with you, and publish a GitHub security
  advisory with the fixed version. We credit you in the advisory unless you ask us not to.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |

Security fixes go into the latest minor release. When a new minor or major version is released, the previous one
receives security fixes for at least six months.

## Scope

In scope: the code in this repository, the NuGet packages, and the container image built from it.

Out of scope: the cloud services themselves (report those to AWS or Microsoft), vulnerabilities in third-party
dependencies that do not affect KeysGateway (report those upstream), and problems that need a compromised host or a
misconfiguration that the documentation warns against. If you are unsure, report it anyway.
