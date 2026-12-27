# r2ucode

r2ucode provides radare2 plugins for inspecting CPU microcode. Each CPU
backend lives in its own directory with its loader, instruction decoder,
analysis code, build rules, tests and documentation.

| Backend | Support |
| --- | --- |
| [AMD](amd/README.md) | Patch identity and diagnostics, pre-Zen triads, Zen quads, hooks, pseudo syntax and partial ESIL |

## Build and run

Install radare2 with its development headers, a C compiler and `pkg-config`.
The tests also use Python 3.

```sh
make
make check
make disasm FILE=/path/to/patch.bin
make r2 FILE=/path/to/patch.bin
```

`make run` displays the first instructions and opens the r2 shell.
Use `make user-install` to install the selected plugin in the radare2 user
plugin directory and `make user-uninstall` to remove it.

## CPU backends

The root Makefile discovers backend directories by their Makefiles and
selects the first one alphabetically. AMD is currently the only backend.
Use `CPU` to select one explicitly or run make in that directory.

```sh
make CPU=amd check
make -C amd check
```

Build products stay in the selected directory. For example, on macOS you
can test a local build with `r2 -NN -I ./amd/core_amducode.dylib patch.bin`.
After installation, run `r2 patch.bin` to use your installed plugins.

To add a CPU, create a sibling directory alongside `amd/` with its own
Makefile and README. Implement the targets listed in the [root Makefile](Makefile)
and keep CPU-specific file formats, examples and tests in that directory.

Licensed under GPL-2.0-or-later.
