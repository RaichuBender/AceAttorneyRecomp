#!/usr/bin/env python3
"""Extract and inspect Phoenix Wright: Ace Attorney (USA, AGYE rev 0).

  aa1ds.py extract ROM [-o extract]   split code, files and archives
  aa1ds.py scripts ROM [-o extract]   disassemble all scripts to text
  aa1ds.py check   ROM                verify formats; non-zero exit on failure

Standard library only. Output contains copyrighted data: do not commit it.
"""
import argparse, collections, hashlib, struct, sys
from pathlib import Path

SHA1 = "0631d0cd418ac4f1cbc387a85303c8ad8b104d58"

# Operand count of each script command. 00-4E follow the GBA game; 4D and up
# were read from the DS handlers in the table at 0x020b3f98.
# STUB commands return without advancing, so valid scripts never contain them.
ARGS = {
    0x00:0, 0x01:0, 0x02:0, 0x03:1, 0x04:1, 0x05:2, 0x06:2, 0x07:0, 0x08:2, 0x09:3, 0x0A:1, 0x0B:1,
    0x0C:1, 0x0D:0, 0x0E:1, 0x0F:2, 0x10:1, 0x11:0, 0x12:3, 0x13:1, 0x14:0, 0x15:0, 0x16:0, 0x17:1,
    0x18:1, 0x19:2, 0x1A:4, 0x1B:1, 0x1C:1, 0x1D:1, 0x1E:3, 0x1F:0, 0x20:1, 0x21:0, 0x22:2, 0x23:2,
    0x24:0, 0x25:1, 0x26:1, 0x27:2, 0x28:1, 0x29:1, 0x2A:3, 0x2B:0, 0x2C:1, 0x2D:0, 0x2E:0, 0x2F:2,
    0x30:1, 0x31:2, 0x32:2, 0x33:5, 0x34:1, 0x35:2, 0x36:1, 0x37:2, 0x38:1, 0x39:1, 0x3A:3, 0x3B:2,
    0x3C:1, 0x3D:1, 0x3E:1, 0x3F:0, 0x40:0, 0x41:0, 0x42:1, 0x43:1, 0x44:1, 0x45:0, 0x46:1, 0x47:2,
    0x48:2, 0x49:0, 0x4A:1, 0x4B:1, 0x4C:0, 0x4D:2, 0x4E:1, 0x55:2, 0x5C:3, 0x5D:1, 0x5F:3,
    0x65:2, 0x68:0, 0x69:2, 0x6A:1, 0x6B:3, 0x6F:1, 0x74:2, 0x75:4, 0x76:2, 0x77:2, 0x78:1, 0x79:0,
    0x7A:1, 0x7B:2,
}
STUB = {0x4F,0x50,0x51,0x52,0x53,0x54,0x56,0x57,0x58,0x59,0x5A,0x5B,0x5E}
NOP = {c for c in range(0x60, 0x80) if c not in ARGS}
ARGS.update({c: 0 for c in NOP})

GLYPH = {0x80 + i: c for i, c in enumerate(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")}
# Punctuation identified from context. Unlisted codes print as {xxx}; they
# include leftover Japanese text.
GLYPH.update({0x17F: " ", 0x16F: ",", 0x161: ".", 0x173: "'", 0x0BE: "!", 0x0BF: "?", 0x181: '"',
              0x180: "-", 0x165: "(", 0x166: ")", 0x16D: ":", 0x172: "*", 0x17C: "&", 0x184: "$",
              0x185: "#", 0x177: "%", 0x171: "/", 0x170: "+", 0x188: "=", 0x18A: "é"})


def decompress(b):
    """Nitro/GBA BIOS LZ77 (0x10) and RLE (0x30). Returns (data, bytes used)."""
    kind, n = b[0], int.from_bytes(b[1:4], "little")
    o, p = bytearray(), 4
    if kind == 0x10:
        while len(o) < n:
            flags = b[p]; p += 1
            for k in range(8):
                if len(o) >= n: break
                if flags & (0x80 >> k):
                    x = b[p] << 8 | b[p + 1]; p += 2
                    dist = (x & 0xFFF) + 1
                    if dist > len(o): raise ValueError("bad LZ distance")
                    for _ in range((x >> 12) + 3): o.append(o[-dist])
                else:
                    o.append(b[p]); p += 1
    elif kind == 0x30:
        while len(o) < n:
            f = b[p]; p += 1
            if f & 0x80: o += b[p:p + 1] * ((f & 0x7F) + 3); p += 1
            else: o += b[p:p + f + 1]; p += f + 1
    else:
        raise ValueError(f"unknown compression {kind:#x}")
    if len(o) != n or p > len(b): raise ValueError("bad compressed length")
    return bytes(o), p


def parse_archive(b, base=0):
    """`u32 count; {u32 offset, size}[count]`, offsets from base. None if invalid."""
    if base + 12 > len(b): return None
    n = struct.unpack_from("<I", b, base)[0]
    head = 4 + 8 * n
    if not 0 < n < 5000 or base + head > len(b): return None
    t = [struct.unpack_from("<II", b, base + 4 + 8 * i) for i in range(n)]
    pos = head
    for off, size in t:
        if not 0 <= off - pos < 4: return None
        pos = off + size
    return t if base + pos <= len(b) else None


class Rom:
    def __init__(self, path):
        self.d = d = Path(path).read_bytes()
        got = hashlib.sha1(d).hexdigest()
        if got != SHA1: sys.exit(f"unsupported ROM: sha1 {got}, expected {SHA1}")
        u = lambda o: struct.unpack_from("<I", d, o)[0]
        self.arm9 = d[u(0x20):u(0x20) + u(0x2C)]
        self.arm7 = d[u(0x30):u(0x30) + u(0x3C)]
        fnt, fat = u(0x40), u(0x48)
        self.files = {}
        def walk(i, path):
            o = fnt + (i & 0xFFF) * 8
            p, fid = fnt + u(o), struct.unpack_from("<H", d, o + 4)[0]
            while d[p]:
                l = d[p]; name = d[p + 1:p + 1 + (l & 127)].decode("ascii"); p += 1 + (l & 127)
                if l & 0x80:
                    walk(struct.unpack_from("<H", d, p)[0], path + name + "/"); p += 2
                else:
                    self.files[path + name] = d[u(fat + 8 * fid):u(fat + 8 * fid + 4)]; fid += 1
        walk(0xF000, "")

    def scripts(self):
        m = self.files["mes_all.bin"]
        t = parse_archive(m)
        return [decompress(m[o:o + s])[0] for o, s in t[1::2]]


def sections(s):
    """Split the header table into (section offsets, jump labels).

    Sections come first, in ascending order. Entries after them are labels for
    commands 35/36: low half = byte offset in a section, high half = section.
    """
    n = struct.unpack_from("<I", s)[0]
    t = struct.unpack_from(f"<{n}I", s, 4)
    k = 1
    while k < n and t[k - 1] < t[k] < len(s): k += 1
    return list(t[:k]), [(x >> 16, x & 0xFFFF) for x in t[k:]]


def disasm(s):
    """Yield (section, offset, kind, values). kind: op, text, data, error."""
    off, _ = sections(s)
    for idx, (a, b) in enumerate(zip(off, off[1:] + [len(s)])):
        w = struct.unpack_from(f"<{(b - a) // 2}H", s, a)
        if not w or w[0] != 0:          # code sections start with command 00
            yield idx, a, "data", w; continue
        i = 0
        while i < len(w):
            c = w[i]
            if c >= 0x80:
                j = i
                while j < len(w) and w[j] >= 0x80: j += 1
                yield idx, a + 2 * i, "text", w[i:j]; i = j; continue
            n = ARGS.get(c)
            if c in STUB or n is None or i + 1 + n > len(w):
                yield idx, a + 2 * i, "error", w[i:i + 12]; break
            yield idx, a + 2 * i, "op", w[i:i + 1 + n]; i += 1 + n


def text(v): return "".join(GLYPH.get(x, f"{{{x:03X}}}") for x in v)


def cmd_scripts(rom, out):
    out = out / "scripts"; out.mkdir(parents=True, exist_ok=True)
    for k, s in enumerate(rom.scripts()):
        L, cur = [], None
        for sec, o, kind, v in disasm(s):
            if sec != cur: L.append(f"\nsection_{sec:03d}: ; {o:#x}"); cur = sec
            if kind == "text": L.append(f'    "{text(v)}"')
            elif kind == "op": L.append(f"    cmd_{v[0]:02X} " + ", ".join(f"{x:#x}" for x in v[1:]))
            else: L.append(f"    .{kind} " + ", ".join(f"{x:#x}" for x in v))
        (out / f"script_{k:02d}.txt").write_text("\n".join(L) + "\n")
    print(f"wrote {k + 1} scripts to {out}")


def cmd_extract(rom, out):
    for name, b in {"arm9.bin": rom.arm9, "arm7.bin": rom.arm7, **{"rom/files/" + k: v for k, v in rom.files.items()}}.items():
        p = out / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(b)
    print(f"wrote {len(rom.files) + 2} files to {out}")


def cmd_check(rom):
    bad, ops, glyphs, kinds = 0, collections.Counter(), collections.Counter(), collections.Counter()
    nlabel = 0
    for k, s in enumerate(rom.scripts()):
        starts = set()
        for sec, o, kind, v in disasm(s):
            starts.update(range(o, o + 2 * len(v), 2) if kind == "text" else [o])
            kinds[kind] += 1
            if kind == "op": ops[v[0]] += 1
            elif kind == "text": glyphs.update(x for x in v if x not in GLYPH)
            elif kind == "error":
                bad += 1; print(f"script {k} section {sec} @{o:#x}: {[hex(x) for x in v]}")
        off, labels = sections(s); nlabel += len(labels)
        for i, (sec, o) in enumerate(labels):
            if sec >= len(off) or off[sec] + o not in starts:
                bad += 1; print(f"script {k} label {i}: section {sec} +{o:#x} is not an instruction")
    print("jump labels checked:", nlabel)
    print("script items:", dict(kinds))
    print("commands used:", " ".join(f"{c:02X}:{n}" for c, n in sorted(ops.items())))
    print("no-op commands used:", sorted(hex(c) for c in ops if c in NOP))
    print("unmapped glyphs:", {hex(g): n for g, n in glyphs.most_common(30)})
    print("FAIL" if bad else "OK", f"({bad} errors)")
    return bool(bad)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["extract", "scripts", "check"]); ap.add_argument("rom")
    ap.add_argument("-o", "--out", type=Path, default=Path("extract"))
    a = ap.parse_args(); rom = Rom(a.rom)
    if a.cmd == "check": return cmd_check(rom)
    {"extract": cmd_extract, "scripts": cmd_scripts}[a.cmd](rom, a.out)


if __name__ == "__main__": sys.exit(main())
