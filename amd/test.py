# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the native plugin in isolated r2 sessions. No third-party modules."""
import json
import struct
import subprocess
import sys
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

samples = Path(__file__).resolve().parents[2] / "amd-ucode-collection" / "patches"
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
