# AMD microcode for radare2

Run the commands below from the `amd/` directory of [r2ucode](../README.md).

One native core plugin registers the bin loader, architecture decoder and
pseudo formatter. Build it with radare2 development headers, a C compiler and
`pkg-config`. Tested with radare2 6.2.7. These targets open AMD family 0x17
revision 08101004 by default.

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
| `iH`, `iHj` | Family, CPUID, revision, date, loader, encryption and group count |
| `ih`, `iS` | Header fields and section boundaries |
| `is` | Active match slots with ROM addresses, located at their file registers |
| `pd 10 @ entry0` | Micro-ops and sequence words from the first group |
| `e asm.pseudo=true` | Show group, slot, assignments and conditional branches |
| `aoj 1 @ 0x390` | Operands, register accesses, logical word and ESIL |
| `ucode 4` | Header, active ROM matches and first four groups |
| `ucodej` | All groups as JSON, with lossless hexadecimal words |

Addresses are file offsets. `entry0` marks the first group for navigation.
Each group ends with a 32-bit sequence word. Use `pd` or `pdj` for long
listings because `pi` on this r2 build can lose position across block boundaries.

* Families 0x0f–0x12 use 28-byte triads. The decoder undoes the word rotations
  and inversion on the fly, following Antonio Vázquez Blanco's
  [Java codec](../../PreZenTriadCodec.java) and [SLEIGH tables](../../AMDuCodePreZen.sinc).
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

Unknown encodings appear as `unk_op`, `uop` or `sw_raw`. Use `ucodej` for
the logical words in hex, including all undecoded fields.

Encrypted payloads and the unmodeled portions of families 0x14–0x16 stay
read-only data. Use `px @ section.encrypted` or `px @ section.data`.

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
  decoded immediate or microcode address. Family 0x17 targets in patch
  RAM (`0x1fc0`–`0x1fff`) map to file offsets when the quad exists.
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
  as `div1`, `div2`, `scl`, `scr`, `nadd` and `add3`. This trap is an emulator
  diagnostic. The decoder preserves the encoding for further analysis.

`make check` runs the 12 ZenUtils instruction examples and exercises ESIL
in isolated sessions. It also checks the Zen and pre-Zen examples above
when the sibling sample collection is present.

The format and triad decoding follow the sibling
[amd-ucode-patch](../../amd-ucode-patch) parser by Antonio Vázquez Blanco and
Kaya Erchiran. Licensed under GPL-2.0-or-later.
