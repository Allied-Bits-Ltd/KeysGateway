"""
Generates C# tag and enumeration tables for KeysGateway.Kmip from the OASIS KMIP specification HTML files.

The OASIS specifications are the only input: tag values, enumeration values and mask bits are protocol facts
taken from the normative tables (KMIP 1.4 section 9.1.3, KMIP 2.0/2.1 sections 11-12). No third-party
implementation is used.

Usage:
    python -I gen_kmip_tables.py <oasis-kmip-dir> <output-dir>

<oasis-kmip-dir> is the directory that contains the OASIS KMIP specification HTML files, laid out
as in SPECS below (v1.0-1.3/, v1.4/, v2.0/ and v2.1/, as downloaded from docs.oasis-open.org).
"""

import html
import json
import os
import re
import sys
from html.parser import HTMLParser

SPECS = [
    ("1.0", "v1.0-1.3/v1.0-os/kmip-spec-1.0-os.html"),
    ("1.1", "v1.0-1.3/v1.1-os/kmip-spec-v1.1-os/kmip-spec-v1.1-os.html"),
    ("1.2", "v1.0-1.3/v1.2-os/kmip-spec-v1.2-os/kmip-spec-v1.2-os.html"),
    ("1.3", "v1.0-1.3/v1.3-os/kmip-spec-v1.3-os/kmip-spec-v1.3-os.html"),
    ("1.4", "v1.4/v1.4-os/kmip-spec-v1.4-os/kmip-spec-v1.4-os.html"),
    ("2.0", "v2.0/v2.0-os/kmip-spec-v2.0-os/kmip-spec-v2.0-os.html"),
    ("2.1", "v2.1/v2.1-os/kmip-spec-v2.1-os/kmip-spec-v2.1-os.html"),
]

# Mask tables (bit flags carried in Integer items).
MASK_TABLES = {"Cryptographic Usage Mask", "Storage Status Mask", "Protection Storage Mask"}


class TableParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = []
        self.stack = []
        self.cell = None
        self.row = None
        self.heading = ""
        self.heading_text = None

    def handle_starttag(self, tag, attrs):
        if re.fullmatch(r"h[1-6]", tag):
            self.heading_text = ""
        elif tag == "table":
            self.stack.append((self.heading, []))
        elif tag == "tr" and self.stack:
            self.row = []
        elif tag in ("td", "th") and self.stack:
            self.cell = ""

    def handle_endtag(self, tag):
        if re.fullmatch(r"h[1-6]", tag) and self.heading_text is not None:
            self.heading = re.sub(r"\s+", " ", self.heading_text.replace(" ", " ")).strip()
            self.heading_text = None
        elif tag == "table" and self.stack:
            self.tables.append(self.stack.pop())
        elif tag == "tr" and self.stack and self.row is not None:
            self.stack[-1][1].append(self.row)
            self.row = None
        elif tag in ("td", "th") and self.stack and self.cell is not None:
            if self.row is not None:
                self.row.append(re.sub(r"\s+", " ", self.cell.replace("\u00a0", " ")).strip())
            self.cell = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell += data
        if self.heading_text is not None:
            self.heading_text += data


def pascal(name):
    name = name.replace("\u2013", "-").replace("\ufffd", "-")
    parts = re.split(r"[^0-9A-Za-z]+", name)
    out = "".join(p[:1].upper() + p[1:] for p in parts if p)
    if out and out[0].isdigit():
        out = "_" + out
    return out


def parse_hex(v):
    # Values may carry a note, e.g. "420014 (deprecated as of version 1.1)": keep the leading value only.
    # Ranges ("420120 - 42FFFF") are not single values and are rejected.
    v = v.strip()
    if re.search(r"\s[-–�]\s", v):
        return None
    v = re.sub(r"\s*\(.*\)\s*$", "", v).replace(" ", "")
    if v.lower().startswith("0x"):
        v = v[2:]
    if not re.fullmatch(r"[0-9A-Fa-f]+", v):
        return None
    return int(v, 16)


def extract(path):
    p = TableParser()
    with open(path, encoding="utf-8", errors="replace") as f:
        p.feed(f.read())
    tags = {}
    enums = {}
    for heading, rows in p.tables:
        if len(rows) < 3 or len(rows[0]) != 1:
            continue
        title = rows[0][0]
        header = [c.lower() for c in rows[1]]
        if title == "Tag" and len(header) == 2:
            for r in rows[2:]:
                if len(r) != 2:
                    continue
                name, value = r
                name = re.sub(r"\s+", " ", name.replace("�", " ").replace(" ", " ")).strip()
                if name.startswith("(") or name in ("Reserved", "Extensions") or not pascal(name):
                    continue
                val = parse_hex(value)
                if val is None:
                    continue
                tags[name] = val
        elif header == ["name", "value"]:
            # Prefer the section heading ("11.57 Ticket Type Enumeration"): some table captions are wrong
            # (KMIP 2.1 labels the Ticket Type table "State").
            m = re.match(r"^[\d.]+\s+(.*?)\s+Enumeration$", heading)
            if m:
                title = m.group(1)
            title = re.sub(r"\s*Enumeration$", "", title).strip()
            title = {"Batch Error Continuation": "Batch Error Continuation Option",
                     "Object Group Member Option": "Object Group Member",
                     "Profile Name Type": "Profile Name",
                     "Destroy Action Type": "Destroy Action",
                     "Recommended Curve Enumeration": "Recommended Curve"}.get(title, title)
            items = {}
            for r in rows[2:]:
                if len(r) != 2:
                    continue
                name, value = r
                name = re.sub(r"\s+", " ", name.replace("�", " ").replace(" ", " ")).strip()
                if name.startswith("(") or name.lower().startswith("extension") or not pascal(name):
                    continue
                val = parse_hex(value)
                if val is None:
                    continue
                items[name] = val
            if items:
                enums.setdefault(title, {}).update(items)
    return tags, enums


def main():
    src, out = sys.argv[1], sys.argv[2]
    all_tags = {}      # name -> (value, first version)
    all_enums = {}     # enum -> name -> (value, first version)
    conflicts = []
    for ver, rel in SPECS:
        tags, enums = extract(os.path.join(src, rel))
        print(f"KMIP {ver}: {len(tags)} tags, {len(enums)} enumerations/masks", file=sys.stderr)
        for n, v in tags.items():
            if n in all_tags and all_tags[n][0] != v:
                conflicts.append(f"tag {n}: {all_tags[n][0]:06X} vs {v:06X} ({ver})")
                continue
            all_tags.setdefault(n, (v, ver))
        for e, items in enums.items():
            d = all_enums.setdefault(e, {})
            for n, v in items.items():
                if n in d and d[n][0] != v:
                    conflicts.append(f"enum {e}.{n}: {d[n][0]:X} vs {v:X} ({ver})")
                    continue
                d.setdefault(n, (v, ver))

    # Duplicate values under different names (renames between versions) are allowed for tags: keep all names.
    os.makedirs(out, exist_ok=True)
    header = (
        "// <auto-generated>\n"
        "// Generated by tools/specgen/gen_kmip_tables.py from the OASIS KMIP 1.0 to 1.4, 2.0 and 2.1 specifications.\n"
        "// Do not edit by hand; re-run the generator instead.\n"
        "// </auto-generated>\n\n"
        "#pragma warning disable CA1008, CA1027, CA1028, CA1069, CA1707, CA1711, CA1712, CA1720, CA2217, CS1591, S2342, S2344, S2346, S4070, SA1602, SA1629, RCS1135, RCS1154, RCS1191, MA0062\n\n"
        "namespace KeysGateway.Kmip.Protocol;\n\n"
    )

    lines = [header, "/// <summary>KMIP tag values (KMIP 1.4 section 9.1.3.1, KMIP 2.x section 10.1.1).</summary>\n",
             "public enum KmipTag : uint\n{\n"]
    used = set()
    for n, (v, ver) in sorted(all_tags.items(), key=lambda kv: (kv[1][0], kv[0])):
        cs = pascal(n)
        if cs in used:
            cs += "_" + ver.replace(".", "")
        if cs in used:
            conflicts.append(f"tag name collision: {n}")
            continue
        used.add(cs)
        lines.append(f"    /// <summary>{html.escape(n)} (since KMIP {ver}).</summary>\n    {cs} = 0x{v:06X},\n\n")
    lines.append("}\n")
    with open(os.path.join(out, "KmipTag.g.cs"), "w", encoding="utf-8", newline="\r\n") as f:
        f.write("".join(lines))

    # Specification names of tags, for KMIP 1.x attribute names ("Cryptographic Algorithm") and diagnostics.
    tag_lines = [header, "/// <summary>The specification names of KMIP tags.</summary>\n",
                 "public static partial class KmipTagNames\n{\n",
                 "    private static readonly Dictionary<KmipTag, string> Names = new()\n    {\n"]
    seen_values = set()
    for n, (v, ver) in sorted(all_tags.items(), key=lambda kv: (kv[1][0], kv[0])):
        if v in seen_values:
            continue  # the first name wins for renamed tags
        seen_values.add(v)
        tag_lines.append(f"        [(KmipTag)0x{v:06X}] = \"{n}\",\n")
    tag_lines.append("    };\n}\n")
    with open(os.path.join(out, "KmipTagNames.g.cs"), "w", encoding="utf-8", newline="\r\n") as f:
        f.write("".join(tag_lines))

    lines = [header]
    names = []
    for e in sorted(all_enums):
        items = all_enums[e]
        is_mask = e in MASK_TABLES
        cs_enum = "Kmip" + pascal(e)
        names.append((e, cs_enum, is_mask))
        if is_mask:
            lines.append("/// <summary>KMIP " + e + " bit values.</summary>\n[Flags]\n")
        else:
            lines.append("/// <summary>KMIP " + e + " enumeration.</summary>\n")
        lines.append(f"public enum {cs_enum} : uint\n{{\n")
        # Every non-mask enumeration gets a zero member; it is called Unspecified where the specification defines "None".
        zero = "Unspecified" if any(pascal(n) == "None" for n in items) else "None"
        if not is_mask:
            lines.append(f"    /// <summary>No value (not defined by the specification).</summary>\n    {zero} = 0,\n\n")
        used = {zero} if not is_mask else set()
        seen = set()
        for n, (v, ver) in sorted(items.items(), key=lambda kv: (kv[1][0], kv[0])):
            cs = pascal(n)
            # The same value listed twice with different capitalization ("Object Archived" / "Object archived").
            if (cs.lower(), v) in seen:
                continue
            seen.add((cs.lower(), v))
            if cs in used:
                cs += "_" + ver.replace(".", "")
            if cs in used:
                continue
            used.add(cs)
            lines.append(f"    /// <summary>{html.escape(n)} (since KMIP {ver}).</summary>\n    {cs} = 0x{v:08X},\n\n")
        lines.append("}\n\n")
    with open(os.path.join(out, "KmipEnumerations.g.cs"), "w", encoding="utf-8", newline="\r\n") as f:
        f.write("".join(lines).rstrip("\n") + "\n")

    # Machine-readable copy for the test harness and for documentation.
    data = {
        "tags": {n: v for n, (v, _) in all_tags.items()},
        "enums": {e: {n: v for n, (v, _) in items.items()} for e, items in all_enums.items()},
        "masks": sorted(MASK_TABLES & set(all_enums)),
    }
    with open(os.path.join(out, "kmip-tables.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=1, sort_keys=True)

    for c in conflicts:
        print("CONFLICT: " + c, file=sys.stderr)
    print(f"{len(all_tags)} tags, {len(all_enums)} enumerations", file=sys.stderr)
    if conflicts:
        sys.exit(1)


if __name__ == "__main__":
    main()
