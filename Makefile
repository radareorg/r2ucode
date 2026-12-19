R2 ?= r2
PKG_CONFIG ?= pkg-config
EXT := $(shell $(R2) -H R2_LIBEXT)
PLUGINDIR ?= $(shell $(R2) -H R2_USER_PLUGINS)
PLUGINS = bin_amducode.$(EXT) arch_amducode.$(EXT) asm_amducode.$(EXT)
FILE ?= $(firstword $(wildcard ../amd-ucode-collection/patches/family17*rev08101004*.bin))
LOCAL_R2 = $(R2) -NN $(addprefix -I ,$(PLUGINS)) -i amducode.r2.js
CFLAGS ?= -O2 -Wall -Wextra -Wno-unused-parameter

all: $(PLUGINS)

%_amducode.$(EXT): %_amducode.c amducode.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared $(LDFLAGS) -o $@ $< $(shell $(PKG_CONFIG) --cflags --libs r_$*)

ts: amducode.r2.js

amducode.r2.js: amducode.ts
	tsc --strict --target es2020 --outFile $@ $<

run: all ts
	$(LOCAL_R2) -c 'iH;pd 10 @@ entry0' "$(FILE)"

disasm: all ts
	@$(LOCAL_R2) -q -e scr.color=0 -c 'iH;pD $$SS @@ entry0' "$(FILE)"

install: all
	mkdir -p "$(DESTDIR)$(PLUGINDIR)"
	cp $(PLUGINS) "$(DESTDIR)$(PLUGINDIR)/"

uninstall:
	cd "$(DESTDIR)$(PLUGINDIR)" && rm -f $(PLUGINS)

user-install: install ts
	cp amducode.r2.js "$(DESTDIR)$(PLUGINDIR)/"

user-uninstall user-unintall: uninstall
	rm -f "$(DESTDIR)$(PLUGINDIR)/amducode.r2.js"

clean:
	rm -f $(PLUGINS) amducode.r2.js

.PHONY: all ts run disasm install uninstall user-install user-uninstall user-unintall clean
