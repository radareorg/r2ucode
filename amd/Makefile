R2 ?= r2
PKG_CONFIG ?= pkg-config
EXT := $(shell $(R2) -H R2_LIBEXT)
PLUGINDIR ?= $(shell $(R2) -H R2_USER_PLUGINS)
PLUGIN = core_amducode.$(EXT)
SRC = core_amducode.c bin_amducode.c patch_amducode.c ident_amducode.c arch_amducode.c asm_amducode.c
FILE ?= $(firstword $(wildcard ../../amd-ucode-collection/patches/family17*rev08101004*.bin))
LOCAL_R2 = $(R2) -NN -I ./$(PLUGIN)
CFLAGS ?= -O2 -Wall -Wextra -Wno-unused-parameter

all: $(PLUGIN)

$(PLUGIN): $(SRC) amducode.h esil_amducode.inc.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -fvisibility=hidden -fPIC -shared $(LDFLAGS) -o $@ $(SRC) $(shell $(PKG_CONFIG) --cflags --libs r_core)

check: all
	python3 test.py "$(R2)" ./$(PLUGIN)

run: all
	$(LOCAL_R2) -c 'iH;pd 10 @@ entry0' "$(FILE)"

disasm: all
	@$(LOCAL_R2) -q -e scr.color=0 -c 'iH;pD $$SS @@ entry0' "$(FILE)"

r2: all
	@$(LOCAL_R2) "$(FILE)"

install user-install: all
	mkdir -p "$(DESTDIR)$(PLUGINDIR)"
	cp $(PLUGIN) "$(DESTDIR)$(PLUGINDIR)/"

uninstall user-uninstall user-unintall:
	rm -f "$(DESTDIR)$(PLUGINDIR)/$(PLUGIN)"

clean:
	rm -f $(PLUGIN)

.PHONY: all check run r2 disasm install uninstall user-install user-uninstall user-unintall clean
