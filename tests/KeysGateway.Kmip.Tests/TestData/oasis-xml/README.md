# OASIS KMIP XML test cases

Copied unchanged from the OASIS KMIP specifications (Copyright (c) OASIS Open; each file keeps its notice):

| Folder | Source |
|---|---|
| `1.3-profiles` | KMIP Profiles v1.3 OS, `test-cases/` |
| `1.4-profiles` | KMIP Profiles v1.4 OS, `test-cases/` |
| `1.4-testcases` | KMIP Test Cases v1.4 CN01, `test-cases/` |
| `2.0-profiles` | KMIP Profiles v2.0 OS, `test-cases/` |
| `2.0-testcases` | KMIP Test Cases v2.0 CN01, `test-cases/` |
| `2.1-profiles` | KMIP Profiles v2.1 OS, `test-cases/` |
| `2.1-testcases` | KMIP Test Cases v2.1 CN01, `test-cases/` |

They are used only as test vectors: `OasisXmlVectorTests` converts every request and response message to TTLV
and checks that the codec round-trips it and that every tag and enumeration name resolves.
