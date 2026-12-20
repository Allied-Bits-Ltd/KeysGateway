"""Create and activate an AES-256 key with a name at a KMIP server (what an administrator does before Ceph RGW uses
the key id in SSE-KMS). Usage: kmip_create_key.py HOST PORT PKI-DIR NAME  (PKI-DIR holds ca.pem, client.pem, client.key)."""
import os
import sys
import tempfile

from kmip.core import enums
from kmip.pie import client as pie_client

host, port, pki, name = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
conf.write(
    "[client]\n"
    f"host={host}\nport={port}\n"
    f"certfile={os.path.join(pki, 'client.pem')}\n"
    f"keyfile={os.path.join(pki, 'client.key')}\n"
    f"ca_certs={os.path.join(pki, 'ca.pem')}\n"
    "cert_reqs=CERT_REQUIRED\nssl_version=PROTOCOL_TLS\ndo_handshake_on_connect=True\nsuppress_ragged_eofs=True\n")
conf.close()
with pie_client.ProxyKmipClient(config="client", config_file=conf.name, kmip_version=enums.KMIPVersion.KMIP_1_4) as c:
    uid = c.create(enums.CryptographicAlgorithm.AES, 256, name=name,
                   cryptographic_usage_mask=[enums.CryptographicUsageMask.ENCRYPT, enums.CryptographicUsageMask.DECRYPT])
    c.activate(uid)
    print("created and activated", name)
