# AMD microcode for radare2

One native core plugin registers the bin loader, architecture decoder and
pseudo formatter. Build it with radare2 development headers, a C compiler and
`pkg-config`. Tested with radare2 6.2.7. These targets open AMD family 0x17
revision 08101004 by default.

```sh
make disasm   # Print the whole microcode section and exit
make run      # Show the first two quads and stay in the r2 shell
```

Set `FILE` to choose another patch. For example, to see pre-Zen triads, run

```sh
make disasm FILE="$(echo ../amd-ucode-collection/patches/family0f*rev02000008*.bin)"
```

Use `make user-install` to copy the library to `r2 -H R2_USER_PLUGINS`.
Remove it with `make user-uninstall` (alias `make user-unintall`). Remove any
older standalone amducode plugins and `amducode.r2.js` before upgrading.

To run the local build on macOS, load it before opening the file with `-I`.

```sh
make
sample=$(echo ../amd-ucode-collection/patches/family17*rev08101004*.bin)
r2 -NN -I ./core_amducode.dylib "$sample"
```

With lowercase `-i` the plugin runs `obf` for recognized AMD patches opened
as raw files. The `ucode` commands also work with `-n`.

| Command | Output |
| --- | --- |
| `iH`, `iHj` | Family, CPUID, revision, date, loader, encryption and group count |
| `ih`, `iS` | Header fields and section boundaries |
| `is` | Active match slots with ROM addresses, located at their file registers |
| `pd 10 @ entry0` | Micro-ops and sequence words from the first group |
| `e asm.pseudo=true` | Show group and slot indices in disassembly |

Addresses are file offsets. `entry0` marks the first group for navigation.
Each group ends with a 32-bit sequence word. Use `pd` or `pdj` for long
listings because `pi` on this r2 build can lose position across block boundaries.

* Families 0x0f–0x12 use 28-byte triads. The decoder undoes the word rotations
  and inversion on the fly, following Antonio Vázquez Blanco's
  [Java codec](../PreZenTriadCodec.java) and [SLEIGH tables](../AMDuCodePreZen.sinc).
  Local branch targets include the file offset of the triad array.
* Plaintext Zen patches use 36-byte quads. The family 0x17 sample above has
  64 quads at `0x380`. Its first recognized arithmetic instruction is
  `add.q reg13, reg13, 0x200` at `0x390`. Zen decoding is partial and follows
  the [RISC86 reference](https://github.com/google/security-research/blob/master/pocs/cpus/entrysign/zentool/docs/reference.md),
  [field layouts](https://github.com/google/security-research/blob/master/pocs/cpus/entrysign/zentool/ucode.h)
  and [opcode numbers](https://github.com/google/security-research/blob/master/pocs/cpus/entrysign/zentool/risc86.h).

Unknown encodings appear as `unk_op`, `uop` or `sw_raw`. Use `ucodej` for
the logical words in hex, including all undecoded fields.

Encrypted payloads and the unmodeled portions of families 0x14–0x16 stay
read-only data. Use `px @ section.encrypted` or `px @ section.data`.

`ucode 4` prints the header, ROM matches and first four groups. `ucodej`
returns all groups as JSON, with hexadecimal strings for lossless 64-bit values.

The format and triad decoding follow the sibling
[amd-ucode-patch](../amd-ucode-patch) parser by Antonio Vázquez Blanco and
Kaya Erchiran. Licensed under GPL-2.0-or-later.
