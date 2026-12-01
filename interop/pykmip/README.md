# PyKMIP interoperability test

`pykmip_interop.py` drives the KeysGateway KMIP TLS listener with the PyKMIP client over mutual TLS, in KMIP 1.4
and 2.0. It is run by `KeysGateway.Kmip.Tests.Interop.PyKmipInteropTests`. PyKMIP is a **test tool only**; it is
never referenced by, linked into, or shipped with KeysGateway.

## Setup (once)

PyKMIP is loaded from a local clone of the PyKMIP repository (v0.11.0), given by `KEYSGATEWAY_PYKMIP_SRC`; only its
Python dependencies are installed, into a local virtual environment that git ignores:

```powershell
python -m venv interop\pykmip\.venv
```

```powershell
interop\pykmip\.venv\Scripts\python.exe -m pip install cryptography six enum-compat sqlalchemy
```

SQLAlchemy is needed only because PyKMIP imports it even on the client side.

## Run

```powershell
$env:KEYSGATEWAY_PYKMIP_PYTHON = "$PWD\interop\pykmip\.venv\Scripts\python.exe"; $env:KEYSGATEWAY_PYKMIP_SRC = "<path to the PyKMIP clone>"; dotnet test --project tests\KeysGateway.Kmip.Tests -- --filter-class "*PyKmipInteropTests"
```

Set `KEYSGATEWAY_INTEROP_REPORT_DIR` to also save the per-step JSON reports. Without the two variables the test is
reported as **skipped (not executed)**.

## What it checks

Each run uses a fresh test PKI. The client verifies the server chain against `ca.pem`; like pg_tde today, PyKMIP
does not check the server host name.

1. Register an AES-256 symmetric key with a name and usage mask.
2. Locate it by name: exactly one hit.
3. Get: the key material is byte-identical; algorithm and length are correct.
4. Get Attributes (State, Name, Cryptographic Length): State is Pre-Active.
5. Register and get Secret Data (password).
6. Register and get an Opaque Object.
7. A duplicate name is refused (1.4: Invalid Field; 2.0: Non Unique Name Attribute).
8. An operation the gateway does not implement (MAC) is refused as Operation Not Supported.
9. Get of an unknown identifier returns Item Not Found (2.0: Object Not Found).
10. Create an AES-256 key, then Activate it; a second Activate is refused as a wrong lifecycle state.
11. Get Attribute List names State, Name, Cryptographic Length and Activation Date.
12. Modify Attribute renames the key and Delete Attribute removes the name; Locate follows both.
13. Changing a read-only attribute is refused (1.4: Permission Denied; 2.0: Attribute Read Only).
14. Destroy of an Active key is refused; after Revoke it is Deactivated, Destroy makes it Destroyed, and Get is refused
    (1.4: Illegal Operation; 2.0: Object Destroyed).
15. Revoke with Key Compromise, then Destroy: the state is Destroyed Compromised.
16. A name is reusable after its object is destroyed, and Locate finds only the new object.
17. Query lists Create, Register, Get, Destroy, Query and Discover Versions, symmetric keys and the vendor name.
18. Discover Versions returns the requested versions in order, and all supported versions (2.0 first) otherwise.
