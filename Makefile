CPUS := $(patsubst %/Makefile,%,$(wildcard */Makefile))
CPU ?= $(firstword $(CPUS))
TARGETS := all check run r2 disasm install uninstall user-install user-uninstall user-unintall clean

ifeq ($(filter $(CPUS),$(CPU)),)
$(error Unknown CPU '$(CPU)'. Available backends: $(CPUS))
endif

# Keep relative paths anchored at the caller's directory across make -C.
path_arg = $(if $($(1)),$(1)="$(if $(filter /%,$($(1))),,$(CURDIR)/)$($(1))")

$(TARGETS):
	@$(MAKE) --no-print-directory -C "$(CPU)" $@ $(foreach var,FILE DESTDIR PLUGINDIR,$(call path_arg,$(var)))

.PHONY: $(TARGETS)
