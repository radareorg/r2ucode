# AMD microcode for radare2

Run the commands below from the `amd/` directory of [r2ucode](../README.md).

One native core plugin registers the bin loader, architecture decoder and
pseudo formatter. Build it with radare2 development headers, a C compiler and
`pkg-config`. Tested with radare2 6.2.7. These targets open AMD family 0x17
revision 08101004 by default, taken from a checkout of
[amd-ucode-collection](https://github.com/amd-zenith/amd-ucode-collection)
next to r2ucode.

```sh
make disasm   # Print the whole microcode section and exit
make r2       # Open the patch in an interactive r2 shell
make run      # Show the first two quads and stay in the r2 shell
make check    # Check decoding and ESIL with Python 3 and r2
```

Set `FILE` to choose another patch. For example, to see pre-Zen triads, run

```sh
make disasm FILE="$(echo ../../amd-ucode-collection/patches/family0f*rev02000008*.bin)"
```

Use `make user-install` to copy the library to `r2 -H R2_USER_PLUGINS`.
Remove it with `make user-uninstall` (alias `make user-unintall`). Remove any
older standalone amducode plugins and `amducode.r2.js` before upgrading.

To run the local build on macOS, load it before opening the file with `-I`.

```sh
make
sample=$(echo ../../amd-ucode-collection/patches/family17*rev08101004*.bin)
r2 -NN -I ./core_amducode.dylib "$sample"
```

After `make user-install`, use `r2 "$sample"` to load the installed plugin
alongside other plugins such as r2dq. To use r2dq with a local build only,
omit `-NN` from the command above. Run `af` at `entry0` and then `pdqa` to
compare assembly with the decompiled function. Unknown operations, segmented
memory and transfers into ROM can leave gaps in the output.

With lowercase `-i` the plugin runs `obf` for recognized AMD patches opened
as raw files. The `ucode` commands also work with `-n`. The library needs
an r2 core to register the other three plugins.

| Command | Output |
| --- | --- |
| `iH`, `iHj` | Family, microarchitecture, codename, CPUID, revision, date, loader, encryption, group count and warnings. The JSON adds every header, body header and match register field |
| `ih`, `iS` | Header fields, with the Zen patch level decoded, and section boundaries: header, signature, modulus, check, body_header, matches, triads or quads, padding |
| `i` | Target in `machine`, microarchitecture in `subsys`, build date and signing in `flags` |
| `is` | Active match slots with ROM addresses, located at their file registers, and a `uc_XXXX` label on every group |
| `pd 10 @ entry0` | Micro-ops and sequence words from the first group |
| `e asm.pseudo=true` | Show group, slot, assignments and conditional branches |
| `aoj 1 @ 0x390` | Operands, register accesses, logical word and ESIL |
| `ucode 4` | Header, warnings, active ROM matches and first four groups |
| `ucodej` | All groups as JSON, with lossless hexadecimal words |
| `ucode*` | r2 commands that add a banner, a note on every match register and hook references. Run them with `.ucode*` |

Addresses are file offsets. `entry0` marks the first group for navigation.
Each group ends with a 32-bit sequence word. Use `pd` or `pdj` for long
listings because `pi` on this r2 build can lose position across block boundaries.

* Families 0x0f–0x12 use 28-byte triads. The decoder undoes the word rotations
  and inversion on the fly, following Antonio Vázquez Blanco's
  [Java codec](https://github.com/amd-zenith/GhidraAmdMicrocode/blob/main/src/main/java/ghidraamdmicrocode/disasm/PreZenTriadCodec.java)
  and [SLEIGH tables](https://github.com/amd-zenith/GhidraAmdMicrocode/blob/main/data/languages/AMDuCodePreZen.sinc).
  Local branch targets include the file offset of the triad array.
* Plaintext Zen patches use 36-byte quads. The family 0x17 sample above has
  64 quads at `0x380`. Its first recognized arithmetic instruction is
  `add.q reg13, reg13, 0x200` at `0x390`. The decoder follows the
  [ZenUtils instruction definitions](https://github.com/AngryUEFI/ZenUtils/blob/main/zenutils/arch/zen_base.yaml)
  and [sequence decoder](https://github.com/AngryUEFI/ZenUtils/blob/main/zenutils/arch/registry.py)
  for Zen 1 and 2. Later families use matching fields on a best-effort basis.
  Additional names come from the [RISC86 reference](https://github.com/google/security-research/blob/master/pocs/cpus/entrysign/zentool/docs/reference.md),
  [field layouts](https://github.com/google/security-research/blob/master/pocs/cpus/entrysign/zentool/ucode.h)
  and [opcode numbers](https://github.com/google/security-research/blob/master/pocs/cpus/entrysign/zentool/risc86.h).
  The operations that only the [Ghidra SLEIGH model](https://github.com/amd-zenith/GhidraAmdMicrocode/blob/main/data/languages/AMDuCodeZen.sinc)
  names are decoded too: `subb`, `rsub`, `rsbb`, `andn`, `and2`, `mova`, `rol1`,
  `lzcnt`, `crc32c`, the alternate `mov` encodings (`0xb6`, `0xc2`, `0xd0`) and the
  load-execute forms of `add`, `sub`, `subb` and `or`, shown as `add.q reg1, reg2, ls:[reg3+0x10]`.

Unknown encodings appear as `unk_op`, `uop` or `sw_raw`. Use `ucodej` for
the logical words in hex, including all undecoded fields.

Encrypted payloads and the unmodeled portions of families 0x14–0x16 stay
read-only data. Use `px @ section.encrypted` or `px @ section.data`.

## Patch identity and diagnostics

`iH`, `ucode` and `ucodej` report what the Ghidra loader records for a patch:
the family name, the microarchitecture (K8, K10, Bobcat, Bulldozer, Piledriver,
Steamroller, Excavator, Jaguar, Puma and Zen 1 to 6), the codename when the model
is known, and the target as family, model and stepping. The patch level is
decoded where it packs a CPUID (family 0x16 and later), and the two K8 patch
levels with a malformed extended family byte are recognized.

Like the Ghidra loader, r2 opens a patch whose body does not agree with its
header, and says so, where it used to refuse the file. A file still has to look
like a patch: a plausible BCD date, a `0x80xx` loader, a patch level and an
identity word that name known families, and, on the signed families, a signature
block that is not blank and an identity that agrees with the patch level.
Warnings appear in `iH`, `ucode` and the `warnings` array of the JSON:

* the triad count or the u32 checksum in a pre-Zen header disagrees with the triads
* the quad array is not whole quads followed by zero padding
* the body header has flags other than 0 and 1, or a revision that differs from the patch level
* a family 0x14 or 0x15 header flag disagrees with whether the body frame reads back
* a family 0x19 or 0x1a header declares a size other than the file size
* the body is too short for its family. It is then kept as a single `data` section

## Micro-addresses and hooks

Zen patch RAM sits at the top of the 13-bit micro-address space: `0x1fc0` with
64 quads on Zen 1 and 2, `0x1f80` with 128 on Zen 3 and 4, and `0x1e8f` with 369
on Zen 5 and 6. Branch targets in that range map to the quad's file offset, and
each quad has a `uc_XXXX` label with its micro-address. Other targets name the
microcode ROM, which a patch does not contain, and are marked external.

A pre-Zen match register redirects its ROM address to the patch triad at twice
the register's index, shown as `match 2 @ 0x28: ROM 0x06a4 -> uc_0004 @ 0xb0`.
`.ucode*` turns that into a comment on the register and the handler and a data
reference from one to the other. Zen has no known handler convention, so a Zen
register only notes the ROM address it hooks.

Pre-Zen branch targets index the triad array, so `uc_0000` is the first triad
and nothing is mapped above it. The Ghidra loader places pre-Zen patch RAM at
micro-address `0xc00` instead. The sample collection supports the indexed
reading. Its 43 pre-Zen patches hold 563 branches. Read from zero, 95 of them
(17%) land inside the patch's own triads. Read from `0xc00`, 9 do (1.6%). A
32-triad window in a 12-bit space catches about 0.8% by chance.

## Compared with the Ghidra loader

r2 has what the loader records: the identity, header, signature, body header and
match register fields, the checksum and count checks, the patch RAM geometry, the
labels and the hook markup. It has no virtual ROM or patch RAM space. Addresses
stay file offsets, and a label gives the micro-address.

Both decoders name the same pre-Zen operations and fields. On Zen four opcodes
carry different names, and r2 keeps the ZenUtils names and leaves them unmodeled:

| Opcode | r2 | Ghidra |
| --- | --- | --- |
| `0x19` | `nsub` | `subb`, a - b - 1 |
| `0x5c` | `add2` | `addo`, a + b + 1 |
| `0x5e` | `add3` | `add`, an alternate encoding |
| `0x72` | `sbit` | `bitrev` |

r2 also reads `mov rd, seg:[...]` and its store as `ld` and `st`.

Two more differences follow from r2 deciding by family. A patch whose model
falls outside every known range has an unknown microarchitecture, and r2 still
disassembles it with its family's geometry, where Ghidra falls back to its
header-only language. And r2 names the target from the patch level's family. On
pre-Zen families the identity word is an equivalence-table id that can decode to
another family, as the sample collection's family 0x12 patch does (it decodes as
0x10), where Ghidra's banner names the family from that word.

## Analysis and ESIL

Try this in `make run` with the default sample. The final command prints
`0x203` after adding 512 to 3.

```text
s 0x390
aoj 1
aei
aeip
aer reg13=3
aes
aer reg13
```

* `opex.raw` is the logical instruction or sequence word. `val` is the
  decoded immediate or microcode address. Zen targets in patch RAM map to
  file offsets when the quad exists, as described above.
  External targets have `opex.external=true` and no local `jump` edge.
* Zen suffixes `z` and `c` read flags, `Z` and `C` write them, and `n`
  selects native `zf` and `cf` in place of microcode `uzf` and `ucf`.
  The final `b`, `w`, `d` or `q` gives the width. A `?` marks an unknown width.
* ESIL steps one slot at a time. Segment registers such as `ls` and `msr2`
  act as bases in the emulator's address space. External transfers set
  `rom` and completion sets `done`. Inspect those registers before stepping
  further. `opex.immediate` records sequence timing where available.
* The model omits parallel issue, delayed sequencing and device effects.
  It treats `sub2` as subtraction and `movxy` as a choice between inputs.
  Pre-Zen memory operands use flat addresses. Special predicates such as
  `ezf` are independent inputs. These are analysis approximations.
* `opex.modeled=false` and ESIL `TRAP` mark unsupported semantics, including
  unknown words, unresolved wide immediates and internal operations such
  as `div1`, `div2`, `scl`, `scr`, `nadd`, `add2`, `add3`, `lzcnt` and `crc32c`,
  and load-execute operations, whose operand roles are unconfirmed.
  This trap is an emulator diagnostic. The decoder preserves the encoding for
  further analysis.

`make check` runs the 12 ZenUtils instruction examples, the operations only
Ghidra names, and ESIL in isolated sessions. It builds synthetic patches for
every diagnostic above, without the sample collection. When checkouts of
[amd-ucode-collection](https://github.com/amd-zenith/amd-ucode-collection) and
[GhidraAmdMicrocode](https://github.com/amd-zenith/GhidraAmdMicrocode) sit
next to r2ucode it checks the Zen and pre-Zen examples, the patch RAM geometry
and the hook markup, then compares every patch with the Ghidra corpus golden
file: date, patch level, identity, header and body fields, match registers,
checksums and the deobfuscated triads.

The format and triad decoding follow the sibling
[amd-ucode-patch](https://github.com/amd-zenith/amd-ucode-patch) parser by Antonio Vázquez Blanco and
Kaya Erchiran. Licensed under GPL-2.0-or-later.
