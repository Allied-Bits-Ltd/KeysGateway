# MongoDB Enterprise with `kmipUseLegacyProtocol=true`: not run

**Status: not run, and no script exists.** The licence of the free MongoDB Enterprise images does not cover this use.

## Why

The official image `mongodb/mongodb-enterprise-server` can be pulled without a login. Its licence is the MongoDB
Customer Agreement, which in section 2(b) ("Free Evaluation and Development") grants a licence "for evaluation and
development purposes" and states that the Software may not be used for "testing, quality assurance or production
purposes without purchasing a Subscription" (version of the agreement read on 2026-12-14, https://www.mongodb.com/customer-agreement).
An automated end-to-end suite that is run in release testing is testing and quality assurance in that sense, so it needs
a MongoDB subscription. Without one, the suite must not be run or added.

Percona Server for MongoDB (open source) is already covered by `interop/mongodb` and exercises the same
WiredTiger encryption-at-rest KMIP code, with the legacy protocol; that run is the evidence for the gateway's KMIP
behaviour. What it cannot show is that MongoDB Enterprise itself accepts the gateway.

## What would be needed to run it

- A MongoDB subscription (or written permission) that covers automated testing, or an Enterprise build supplied under
  such terms.
- Then a script like `interop/mongodb/run-e2e.sh` with `mongod --enableEncryption --kmipServerName ... --kmipPort ...
  --kmipServerCAFile ... --kmipClientCertificateFile ... --kmipUseLegacyProtocol true` (the option names are taken from
  the MongoDB documentation and must be checked for the version used). The default (non-legacy) mode of recent
  Enterprise releases is not expected to work, because it relies on KMIP Encrypt and Decrypt, which the gateway does not
  implement (see `docs/guide/limitations.md`).

No compatibility claim is made for MongoDB Enterprise.
