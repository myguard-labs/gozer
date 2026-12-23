#!/usr/bin/env python3
"""Write charsets/*.json.gz: Python's character sets, for charset.go.

Run with CPython 3.14.11 from this directory: python3 gen_charsets.py
With --check it compares the files with this Python instead and writes nothing.
"""
import codecs
import encodings
import encodings.aliases
import gzip
import json
import pkgutil
import sys

NONE = "\ufffd"
DOUBLE = ["big5", "big5hkscs", "cp932", "cp949", "cp950", "euc_jp", "euc_kr", "gb18030", "gb2312", "gbk",
          "johab", "shift_jis"]
# Handled by rules in charset.go.
RULES = ["ascii", "utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be",
         "hz", "iso2022_jp", "iso2022_kr"]
# Rare relatives: read as the character set they extend.
RELATIVES = {"iso2022_jp_1": "iso2022_jp", "iso2022_jp_2": "iso2022_jp", "iso2022_jp_3": "iso2022_jp",
             "iso2022_jp_2004": "iso2022_jp", "iso2022_jp_ext": "iso2022_jp", "euc_jis_2004": "euc_jp",
             "euc_jisx0213": "euc_jp", "shift_jis_2004": "shift_jis", "shift_jisx0213": "shift_jis"}


def char(raw, name):
    try:
        return raw.decode(name)
    except UnicodeDecodeError:
        return NONE


def write(name, data):
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    if "--check" in sys.argv[1:]:
        # The contents, not the file: zlib versions compress differently.
        with gzip.open(f"charsets/{name}.json.gz") as f:
            if f.read() != raw:
                sys.exit(f"charsets/{name}.json.gz differs from this Python")
        return
    with open(f"charsets/{name}.json.gz", "wb") as f:
        f.write(gzip.compress(raw, 9, mtime=0))


def two_bytes(name, single, prefix=b""):
    """{lead byte: its 256 characters}; pairs of characters go into the second result."""
    rows, pairs = {}, {}
    for lead in range(0x80, 0x100):
        if not prefix and single[lead] != NONE:
            continue
        row = ""
        for trail in range(256):
            c = char(prefix + bytes([lead, trail]), name)
            if len(c) == 2 and not prefix and trail < 0x80 and c[1] == chr(trail):
                c = NONE  # two characters of one byte
            if len(c) > 1:
                pairs[f"{lead:02x}{trail:02x}"], c = c, NONE
            row += c
        if row != NONE * 256:
            rows[f"{lead:02x}"] = row
    return rows, pairs


def four_bytes():
    """gb18030: [first number, first character, how many] for every run."""
    runs = []
    for n in range(126 * 10 * 126 * 10):
        rest, d = divmod(n, 10)
        rest, c = divmod(rest, 126)
        a, b = divmod(rest, 10)
        if a >= 126:
            break
        u = char(bytes([a + 0x81, b + 0x30, c + 0x81, d + 0x30]), "gb18030")
        if u == NONE and n != 39417:
            continue
        cp = ord(u)
        if runs and n == runs[-1][0] + runs[-1][2] and cp == runs[-1][1] + runs[-1][2]:
            runs[-1][2] += 1
        else:
            runs.append([n, cp, 1])
    return runs


def main():
    names = set(encodings.aliases.aliases) | set(encodings.aliases.aliases.values())
    names |= {m.name for m in pkgutil.iter_modules(encodings.__path__)}
    alias, single = {}, {}
    for name in sorted(names):
        try:
            info = codecs.lookup(name)
        except LookupError:
            continue
        if not info._is_text_encoding or info.name in ("idna", "punycode", "undefined", "utf-7", "unicode-escape",
                                                       "raw-unicode-escape", "mbcs", "oem"):
            continue
        real = RELATIVES.get(info.name, info.name)
        alias[encodings.normalize_encoding(name).lower()] = real
        if real in RULES or real in single:
            continue
        single[real] = "".join(char(bytes([i]), real) for i in range(256))
        if real not in DOUBLE:
            assert single[real] != NONE * 256, real
    # The name of a codec module is not an alias, which matters for a name with a dot.
    known = {encodings.normalize_encoding(a).lower() for a in encodings.aliases.aliases}
    write("names", {"alias": alias, "single": single, "modules": sorted(set(alias) - known)})
    for name in DOUBLE:
        rows, pairs = two_bytes(name, single[name])
        data = {"rows": rows, "pairs": pairs}
        if name == "euc_jp":
            data["rows3"], none = two_bytes(name, single[name], b"\x8f")
            assert not none
        if name == "gb18030":
            data["runs"] = four_bytes()
        if name == "euc_kr":  # syllables written as three letters
            def letters(at):
                out = []
                for c in range(0xA1, 0xFF):
                    seq = bytearray(b"\xa4\xd4\xa4\xa1\xa4\xbf\xa4\xd4")
                    seq[at] = c
                    u = char(bytes(seq), name)
                    out.append(ord(u) - 0xAC00 if len(u) == 1 and u != NONE else -1)
                return out
            data["letters"] = [letters(3), letters(5), letters(7)]
        write(name, data)


if __name__ == "__main__":
    main()
