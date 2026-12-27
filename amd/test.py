# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the native plugin in isolated r2 sessions. No third-party modules."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

r2, plugin = sys.argv[1:]


def run(file, commands, *options, load="-I"):
    cmd = [r2, "-NNq", load, plugin, "-e", "scr.color=0", *options, "-c", commands, str(file)]
    result = subprocess.run(cmd, check=True, capture_output=True, text=True)
    assert not result.stderr, result.stderr
    return result.stdout.strip()


def raw(data, commands):
    return run("hex://" + data.hex(), "e asm.cpu=quad;" + commands, "-a", "amducode")


# ZenUtils/tests/test_asm_disasm.py, with explicit qword suffixes and ld/st.
vectors = [
    (0x382F9E108CE00000, "add.nq reg1, reg3, reg7"),
    (0x382F9C1000000000, "add.q reg0, reg0, reg0"),
    (0x382F9C108C080042, "add.q reg1, reg3, 0x42"),
    (0x382F9E108C080042, "add.nq reg1, reg3, 0x42"),
    (0x385A8FF08C080042, "xor.zcZCnd reg1, reg3, 0x42"),
    (0x20021C2000081FC0, "jz.z 0x1fc0"),
    (0x20049C0000081FE2, "jge 0x1fe2"),
    (0x286F3C1EF0008400, "ld.q r13, cpuid:[r12]"),
    (0x18505C073C07B000, "st.q msr2:[reg15], reg14"),
    (0x286F20173DC09820, "ld.b reg14, ls:[reg15+reg14+0x20]"),
    (0x38501C1080E00000, "mov.q reg1, reg7"),
    (0x38501C1080084242, "mov.q reg1, 0x4242"),
]
for word, text in vectors:
    op, = json.loads(raw(struct.pack("<Q", word), "aoj 1"))
    assert op["opcode"] == text, op
    assert int(op["opex"]["raw"], 16) == word and op["opex"]["modeled"]
    assert op["esil"] and op["pseudo"].startswith("quad[0].op[0]")

unknown, = json.loads(raw(bytes(8), "aoj 1"))
assert not unknown["opex"]["modeled"] and unknown["esil"].endswith(",1,TRAP")
assert unknown["opex"]["raw"] == "0x0000000000000000"

# A random seek must still find the upper half of a wide immediate.
pair = bytes.fromhex("34120080101c5038 42420a80101c5038")
assert json.loads(raw(pair, "aoj 1 @ 8"))[0]["val"] == 0x12344242


def step(word, setup, output):
    cmd = f"aei;aeip;{setup};aes;{output}"
    return [int(x, 16) for x in raw(struct.pack("<QQ", word, 0), cmd).splitlines()]


assert step(vectors[0][0], "aer reg3=3;aer reg7=0x40", "aer reg1;aer pc") == [0x43, 8]
assert step(vectors[4][0], "aer reg3=0x42", "aer reg1;aer zf;aer cf") == [0, 1, 0]
assert step(vectors[8][0], "aer reg15=8;aer reg14=0x1234", "pv8 @ 8") == [0x1234]
assert step(0x286F20173C009800, "aer reg15=1", "aer reg14") == [0x98]
assert step(0x382F81908CE00000, "aer reg3=255;aer reg7=1", "aer reg1;aer uzf;aer ucf") == [0, 1, 1]
print("Zen instruction, operand and ESIL checks passed")


def zen_op(operation, rd=1, rs=3, rt=7, imm=None, size=7, load=0, store=0, segment=0, flags=0, exec_unit=7):
    """Pack a micro-op with the field layout of the Ghidra SLEIGH token."""
    word = exec_unit << 59 | operation << 47 | store << 46 | load << 45 | size << 42 | flags << 37
    word |= rd << 31 | rs << 26
    if imm is None:
        word |= rt << 21
    else:
        word |= 1 << 19 | imm
    if load or store:
        word |= segment << 10
    return word


# Operations the Ghidra SLEIGH model names and ZenUtils does not.
more = [
    (zen_op(0x51), "subb.q reg1, reg3, reg7", ["aer reg3=10;aer reg7=3"], 6),
    (zen_op(0x18), "subb.q reg1, reg3, reg7", ["aer reg3=10;aer reg7=3"], 6),
    (zen_op(0x54), "rsub.q reg1, reg3, reg7", ["aer reg3=3;aer reg7=10"], 7),
    (zen_op(0x56), "rsbb.q reg1, reg3, reg7", ["aer reg3=3;aer reg7=10;aer ucf=1"], 6),
    (zen_op(0xb1), "andn.q reg1, reg3, reg7", ["aer reg3=0xff;aer reg7=0x0f"], 0xf0),
    (zen_op(0xb3), "andn.q reg1, reg3, reg7", ["aer reg3=0x0f;aer reg7=0xff"], 0xf0),
    (zen_op(0xb6), "mov.q reg1, reg7", ["aer reg7=9"], 9),
    (zen_op(0xc2, imm=0x42), "mov.q reg1, 0x42", [""], 0x42),
    (zen_op(0xd0), "mov.q reg1, reg7", ["aer reg7=5"], 5),
    (zen_op(0x4d), "mova.q reg1, reg3", ["aer reg3=11"], 11),
    (zen_op(0x43, imm=3), "rol1.q reg1, reg3, 0x3", ["aer reg3=1"], 0x10),
    (zen_op(0x31), "and2.q reg1, reg3, reg7", ["aer reg3=0xf0f0;aer reg7=0x0ff0"], 0x00f0),
]
for word, text, setup, expected in more:
    op, = json.loads(raw(struct.pack("<Q", word), "aoj 1"))
    assert op["opcode"] == text, (hex(word), op["opcode"], text)
    assert op["opex"]["modeled"], op
    assert step(word, setup[0] or "aer reg0=0", "aer reg1") == [expected], (text, op["esil"])
# Described by the Ghidra model without semantics, or with unconfirmed operands.
for word, text in [(zen_op(0x73), "lzcnt.q reg1, reg7"), (zen_op(0x7b), "crc32c.q reg1, reg3, reg7"),
        (zen_op(0x70), "popcnt.q reg1, reg7")]:
    op, = json.loads(raw(struct.pack("<Q", word), "aoj 1"))
    assert op["opcode"] == text and op["opex"]["modeled"] == text.startswith("popcnt"), op
mem, = json.loads(raw(struct.pack("<Q", zen_op(0x5f, rd=1, rs=2, rt=3, load=1, segment=6) | 0x10), "aoj 1"))
assert mem["opcode"] == "add.q reg1, reg2, ls:[reg3+0x10]" and not mem["opex"]["modeled"], mem
assert [o["type"] for o in mem["opex"]["operands"]] == ["reg", "reg", "mem"]
assert mem["opex"]["operands"][2]["segment"] == "ls" and mem["opex"]["operands"][2]["base"] == "reg3"
assert mem["esil"].endswith(",1,TRAP")
# Bit 19 scales the offset of ld and st, not the load-execute form.
scaled, = json.loads(raw(struct.pack("<Q", zen_op(0x5f, rd=1, rs=2, rt=3, load=1, segment=6) | 1 << 19 | 0x10), "aoj 1"))
assert scaled["opcode"] == "add.q reg1, reg2, ls:[reg3+0x10]", scaled["opcode"]
scaled, = json.loads(raw(struct.pack("<Q", zen_op(0xde, rd=1, rs=2, rt=0, load=1, segment=6) | 1 << 19 | 0x10), "aoj 1"))
assert scaled["opcode"] == "ld.q reg1, ls:[reg2+0x80]", scaled["opcode"]
print("Ghidra-only Zen operations decode")

root = Path(__file__).resolve().parents[2]
samples = root / "amd-ucode-collection" / "patches"
for path in samples.glob("family17*rev08101004*.bin"):
    lines = run(path, "iHj;ucodej 1;b 2304;aoj 320").splitlines()
    header, groups, ops = (json.loads(line) for line in lines if line)
    assert header["groups"] == 64 and len(ops) == 320
    assert groups["groups"][0]["offset"] == 0x380
    assert json.loads(run(path, "iHj", load="-i")) == header
    assert json.loads(run(path, "ucodej 1", "-n")) == groups
    assert all(x["esil"] and "modeled" in x["opex"] for x in ops)
    assert ops[1]["type"] == "store" and ops[1]["refptr"] == 8
    assert ops[2]["regs_read"] == ops[2]["regs_write"] == ["reg13"]
    assert ops[2]["val"] == 512 and "reg13 = reg13 + 0x200" in ops[2]["pseudo"]
    assert ops[4]["opex"]["external"] and "jump" not in ops[4]
    branch = next(x for x in ops if x["addr"] == 0x7b8)
    assert (branch["jump"], branch["fail"]) == (0x7dc, 0x7c0)
    for z, target in [(1, "jump"), (0, "fail")]:
        result = run(path, f"s 0x7b8;aei;aeip;aer uzf={z};aes;aer pc")
        assert int(result, 16) == branch[target]
    print("Zen patch checks passed")
for path in samples.glob("family0f*rev02000008*.bin"):
    ops = json.loads(run(path, "aoj 4"))
    assert ops[0]["opcode"] == "and.q t9d, t10d, 0xfffc"
    assert (ops[2]["jump"], ops[2]["fail"]) == (0x5c, 0x58)
    assert ops[3]["size"] == 4 and ops[3]["opex"]["external"]
    print("Pre-Zen patch checks passed")
for path in list(samples.glob("family1a*enc01*.bin"))[:1]:
    result = json.loads(run(path, "ucodej"))
    assert result["header"]["encrypted"] and not result["groups"] and not result["matches"]
    print("Encrypted patch checks passed")


# Synthetic patches, so the format checks need no sample collection.
def date_bytes():
    return struct.pack("<HBB", 0x2021, 0x28, 0x12)


def header(level, ident, loader=0x8000):
    h = bytearray(32)
    h[0:4] = date_bytes()
    h[4:8] = struct.pack("<I", level)
    h[8:10] = struct.pack("<H", loader)
    h[24:26] = struct.pack("<H", ident)
    return h


def pattern(n, seed=1):
    return bytes((seed + i * 7) & 0xff or 1 for i in range(n))


def triad_patch(triads=3, declared=None, checksum=None, extra=b"", match=0x0123):
    h = header(0x01000020, 0x1000)  # family 0x10
    mr = struct.pack("<8I", match, *([0xffffffff] * 7))
    code = pattern(28 * triads) + extra
    h[10] = triads if declared is None else declared
    total = sum(struct.unpack_from("<I", code, i)[0] for i in range(0, len(code) // 4 * 4, 4)) & 0xffffffff
    h[12:16] = struct.pack("<I", total if checksum is None else checksum)
    return bytes(h) + mr + code


def zen_patch(quads=3, pad=0, rev=0x08101004, enc=0, init=1, matches=22, extra=b"", level=0x08101004,
              ident=0x8110, signature=True):
    h = header(level, ident, 0x8004)
    sig = (bytes([1]) * 256 + bytes([2]) * 256 + bytes(256)) if signature else bytes(768)
    body = struct.pack("<BBHI", init, enc, 0, rev)
    regs = struct.pack("<I", 0x2000 | 0x123) + bytes(4 * (matches - 1))
    nop = struct.pack("<QQQQI", *[zen_op(0xff)] * 4, 0x0202130c)
    return bytes(h) + sig + body + regs + nop * quads + bytes(pad) + extra


def family15_patch(encrypted=False, frame_rev=0x06001234, payload=64):
    h = header(0x06001234, 0x6001 | (0 if encrypted else 0x800))
    frame = bytes(8) + struct.pack("<II", 0, frame_rev)
    return bytes(h) + frame + pattern(payload)


def text(data, commands):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "patch.bin"
        path.write_bytes(data)
        return run(path, commands)


def info(data, commands="iHj"):
    return json.loads(text(data, commands))


good = info(triad_patch())
assert good["family"] == "10" and good["microarch"] == "K10" and good["groups"] == 3 and good["whole"]
assert good["warnings"] == [] and good["triads"] == 3 and good["used"] == ["0123"]
assert good["group_checksum"] == good["checksum"] and good["description"] == "K10"
# A tampered body used to make r2 refuse the file. It loads and reports the problem.
bad = info(triad_patch(checksum=0x12345678))
assert bad["groups"] == 3 and any(w.startswith("Triad checksum") for w in bad["warnings"]), bad["warnings"]
bad = info(triad_patch(declared=9))
assert bad["groups"] == 3 and bad["warnings"] == ["Body holds 3 whole triads (+0 bytes); header declares 9"]
bad = info(triad_patch(extra=b"\x01\x02\x03"))
assert bad["groups"] == 3 and bad["trailing"] == 3 and not bad["whole"]
# The sum covers whole dwords only, so three stray bytes leave no checksum to compare.
assert "group_checksum" not in bad and bad["warnings"][0].startswith("Body holds 3 whole triads (+3 bytes)")
short = info(triad_patch()[:32 + 16])
assert short["body"] == "malformed" and short["groups"] == 0 and short["warnings"][0].startswith("Malformed patch body")
# A malformed body keeps its bytes as raw data right after the header, like the Ghidra loader.
# iSq prints each section's first and end addresses.
assert text(triad_patch()[:32 + 16], "iSq").splitlines() == [
    "0x00000000 0x00000020 -r-- header", "0x00000020 0x00000030 -r-- data"]
assert [line.split()[-1] for line in text(zen_patch(), "iSq").splitlines()] == [
    "header", "signature", "modulus", "check", "body_header", "matches", "quads"]

zen = info(zen_patch())
assert zen["family"] == "17" and zen["microarch"] == "Zen 1" and zen["signed"] and zen["signature_valid"]
assert zen["groups"] == 3 and zen["whole"] and zen["trailing"] == 0 and zen["warnings"] == []
assert zen["patch_fields"] == {"rev": 4, "stepping": 0, "model": 1, "reserved": 0, "ext_model": 1, "ext_family": 8}
assert zen["patch_cpuid"] == "8110" and zen["body_header"]["valid"] and zen["header_size"] == 800
assert zen["used"] == ["0123"] and zen["slots"] == 44 and zen["target"] == "Family 0x17, Model 0x11, Stepping 0"
assert zen["codename"] == "Raven Ridge"
padded = info(zen_patch(pad=36 * 2))
assert padded["groups"] == 3 and padded["trailing"] == 72 and padded["whole"] and padded["warnings"] == []
dirty = info(zen_patch(pad=8, extra=b"\x01"))
assert not dirty["whole"] and dirty["warnings"] == ["Quad array is not whole quads followed by zero padding"]
bad = info(zen_patch(rev=0x08101005))
assert bad["warnings"] == ["Body header: rev 0x08101005 does not match patch level 0x08101004"], bad["warnings"]
bad = info(zen_patch(init=3))
assert bad["warnings"] == ["Body header: unexpected flag values (init_flag=0x03, encrypted=0x00)"] and not bad["body_header"]["valid"]
cut = info(zen_patch()[:800 + 8 + 4 * 21])
assert cut["body"] == "malformed" and cut["groups"] == 0 and "body_header" not in cut
enc = info(zen_patch(enc=1))
assert enc["encrypted"] and enc["body"] == "encrypted" and enc["groups"] == 0 and enc["slots"] == 0

# A blank signature block, a mismatched family or noise is no patch at all, and r2 keeps its own guess.
assert text(zen_patch(), "e asm.arch") == "amducode"
for name, data in [("blank signature", zen_patch(signature=False)), ("wrong family", zen_patch(ident=0x1110)),
                   ("noise", bytes(range(256)) * 4)]:
    assert text(data, "e asm.arch") != "amducode", name

bulldozer = info(family15_patch())
assert bulldozer["microarch"] == "Bulldozer" and bulldozer["body"] == "fam14to15" and not bulldozer["encrypted"]
assert bulldozer["frame"] == {"patch_level": "06001234", "readable": True} and bulldozer["warnings"] == []
assert bulldozer["equivalence_id"] == "6801" and bulldozer["header_encrypted"] is False
locked = info(family15_patch(encrypted=True))
assert locked["body"] == "encrypted" and locked["header_encrypted"] and locked["warnings"] == [
    "Header says the body is encrypted, but its frame reads back"], locked["warnings"]
clear = info(family15_patch(frame_rev=1))
assert clear["warnings"] == ["Header says the body is plaintext, but its frame does not decode"]
print("Synthetic patch checks passed")


# Zen patch RAM geometry: Zen 1 and 2 at 0x1fc0, Zen 3 and 4 at 0x1f80, Zen 5 and 6 at 0x1e8f.
def plaintext_zen(family):
    for path in sorted(samples.glob(f"family{family}*.bin")):
        header = json.loads(run(path, "iHj"))
        if header["groups"] and not header["encrypted"]:
            return path, header


for family, base in [("17", 0x1fc0), ("19", 0x1f80), ("1a", 0x1e8f)]:
    found = plaintext_zen(family)
    if not found:
        continue
    path, header = found
    ops = json.loads(run(path, f"aoj {header['groups'] * 5}"))
    local = external = 0
    for x in ops:
        if "microaddr" not in x["opex"]:
            continue
        target = x["opex"]["microaddr"]
        if base <= target < base + header["groups"]:
            assert x["opex"]["external"] is False
            assert x["jump"] == header["groups_offset"] + (target - base) * 36, (path.name, x)
            local += 1
        else:
            assert x["opex"]["external"] is True and "jump" not in x, (path.name, x)
            external += 1
    assert local and external, (path.name, local, external)
    labels = run(path, "is~uc_").splitlines()
    assert len(labels) == header["groups"] and labels[0].split()[-1] == f"uc_{base:04x}", labels[:2]
    print(f"Family {family} patch RAM geometry checks passed")

# Hooks: a pre-Zen match register redirects its ROM address to the triad at twice its index.
for path in samples.glob("family10*.bin"):
    result = json.loads(run(path, "ucodej 0"))
    hooked = [m for m in result["matches"] if "handler" in m]
    assert hooked and all(int(m["handler"], 16) == 2 * m["slot"] for m in hooked)
    first = hooked[0]
    script = run(path, "ucode*").splitlines()
    assert f"axd 0x{first['handler_offset']:x} @ 0x{first['offset']:x}" in script
    refs = json.loads(run(path, f".ucode*;axtj {first['handler_offset']}"))
    assert any(r["from"] == first["offset"] for r in refs), refs
    names = run(path, f"is~uc_0000").split()
    assert names[-1] == "uc_0000"
    break
print("Match hook checks passed")


# The Ghidra corpus golden file records what its loader decodes from every patch.
golden_file = root / "GhidraAmdMicrocode" / "src" / "test" / "resources" / "ghidraamdmicrocode" / "corpus_golden.tsv"


def cpu(ident):
    return f"{ident:04x}/{0xf + (ident >> 12):02x}:{(ident >> 4 & 15) | (ident >> 8 & 15) << 4:02x}:{ident & 15:x}"


def decode(result):
    h, groups = result["header"], result["groups"]
    ident = int(h["id"], 16)
    out = {
        "date": h["date"], "pl": h["revision"], "fam": h["family"], "extfam": h["extended_family"],
        "anom": str(int(h["anomalous"])), "loader": h["loader"], "hd": h["header_data"],
        "plcpuid": cpu(int(h["patch_cpuid"], 16)) if "patch_cpuid" in h else "none",
        "cpuid": cpu(ident), "henc": str(int(h["header_encrypted"])) if "header_encrypted" in h else "none",
        "u0": h["unknown0"], "u1": h["unknown1"], "sig": h["signature_kind"], "hsize": str(h["header_size"]),
        "bd": h["body"], "benc": str(int(h["encrypted"])), "bsize": str(h["body_size"]),
        "bdsize": str(h["body_data_size"]),
    }
    if h["header_data"] == "fam0fto12":
        out.update(triads=str(h["triads"]), init=str(h["init"]), cksum=h["checksum"], nbdev=h["nb_dev_id"])
    elif h["header_data"] == "fam14to15":
        out["eqid"] = h["equivalence_id"]
    elif h["header_data"] == "fam19to1a":
        out.update(units=str(h["patch_size_units"]), req=h["required"])
    bh = h.get("body_header")
    if bh:
        out["bh"] = "%02x,%02x,%s,%s" % (bh["init_flag"], bh["encrypted"], bh.get("loader_id", bh.get("unknown")), bh["rev"])
    else:
        out["bh"] = "none"
    if h["body"] in ("fam0fto12", "fam17plus"):
        regs = h["match_registers"]
        out.update(mr=f"{len(regs)}:" + ",".join(regs), used="/".join(h["used"]), slots=str(h["slots"]),
                   groups=str(h["groups"]), gsize=str(h["groups_size"]), whole=str(int(h["whole"])))
    if h["body"] == "fam0fto12":
        out["gcksum"] = h.get("group_checksum", "none")
        data = b"".join(struct.pack("<QQQI", *(int(o, 16) for o in g["ops"]), int(g["seq"], 16)) for g in groups)
        out["decoded"] = hashlib.sha256(data).hexdigest()[:16]
    if h["body"] == "fam17plus":
        out["pad"] = str(h["trailing"])
    if h["body"] == "fam14to15":
        out["fpl"] = h["frame"]["patch_level"]
        out["fu1"] = str(h["body_data_size"] - 16)
    if h["family"] in ("14", "15"):
        out["frame"] = str(int(h["frame"]["readable"]))
    return out


def compare(item):
    name, want = item
    got = decode(json.loads(run(samples / name, "ucodej")))
    return [f"{name}: {k}: {want.get(k)} -> {got.get(k)}" for k in sorted(set(want) | set(got)) if want.get(k) != got.get(k)]


if golden_file.exists() and samples.is_dir():
    golden = {}
    for line in golden_file.read_text(encoding="utf-8").splitlines():
        name, fields = line.split("\t", 1)
        golden[name] = dict(f.split("=", 1) for f in fields.strip().split(" "))
    present = [(n, g) for n, g in golden.items() if (samples / n).is_file()]
    with ThreadPoolExecutor(8) as pool:
        mismatches = [m for found in pool.map(compare, present) for m in found]
    assert present and not mismatches, f"{len(mismatches)} differences from the Ghidra reference:\n" + "\n".join(mismatches[:20])
    print(f"Ghidra corpus parity checks passed for {len(present)} patches")
