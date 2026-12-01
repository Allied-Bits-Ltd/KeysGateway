"""
Extracts binary TTLV request/response messages (hex dumps) from the OASIS KMIP 1.1 and 1.2 test-case documents.

Each test case in those documents shows a decoded message followed by its exact TTLV encoding as one hex string.
Only self-consistent messages (outer length matches the dump length) are written.

Usage:
    python -I extract_hex_vectors.py <oasis-kmip-dir> <output-file>
"""

import html
import re
import sys

DOCS = [
    ("1.1", "v1.0-1.3/v1.1-cn01/kmip-testcases-v1.1-cn01/kmip-testcases-v1.1-cn01.html"),
    ("1.2", "v1.0-1.3/v1.2-cn01/kmip-testcases-v1.2-cn01/kmip-testcases-v1.2-cn01.html"),
]


def main():
    src, out = sys.argv[1], sys.argv[2]
    seen = set()
    lines = [
        "# Binary TTLV messages extracted from the OASIS KMIP Test Cases 1.1 and 1.2 (Committee Notes)",
        "# by tools/specgen/extract_hex_vectors.py. Copyright (c) OASIS Open. Used as test vectors only.",
        "# Format: <version> <section-or-index> <hex>",
    ]
    for ver, rel in DOCS:
        with open(f"{src}/{rel}", encoding="utf-8", errors="replace") as f:
            text = html.unescape(re.sub(r"<[^>]+>", " ", f.read()))
        # Hex dumps may be broken across lines or cells; remove whitespace inside long hex runs.
        text = re.sub(r"(?<=[0-9A-F])[\s ]+(?=[0-9A-F]{2})", "", text)
        good = bad = 0
        for i, m in enumerate(re.finditer(r"42007[8B]01[0-9A-F]{8}(?:[0-9A-F]{2})+", text)):
            hexs = m.group(0)
            declared = int(hexs[8:16], 16)
            expected = (8 + declared) * 2
            if len(hexs) < expected:
                bad += 1
                continue
            hexs = hexs[:expected]
            if hexs in seen:
                continue
            seen.add(hexs)
            lines.append(f"{ver} {i} {hexs}")
            good += 1
        print(f"KMIP {ver}: {good} messages, {bad} inconsistent", file=sys.stderr)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
