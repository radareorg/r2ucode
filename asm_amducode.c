// SPDX-License-Identifier: GPL-2.0-or-later
#include <r_asm.h>
#include "amducode.h"

static char *pseudo(RAsmPluginSession *s, const char *text) {
	ut64 offset = s->rasm->pc;
	unsigned stride = amd_stride (s->rasm->config->cpu, &offset);
	if (!stride) {
		return NULL;
	}
	const char *kind = stride == AMD_TRIAD? "triad": "quad";
	ut64 group = offset / stride;
	if (offset % stride == stride - 4) {
		return r_str_newf ("%s[%" PFMT64u "].seq = %s", kind, group, text);
	}
	unsigned slot = (offset % stride) / 8;
	return r_str_newf ("%s[%" PFMT64u "].op[%u] = %s", kind, group, slot, text);
}

RAsmPlugin r_asm_plugin_amducode = {
	.meta = {
		.name = "amducode",
		.desc = "AMD microcode group and slot indices",
		.license = "GPL-2.0-or-later",
	},
	.parse = pseudo,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ASM,
	.data = &r_asm_plugin_amducode,
	.version = R2_VERSION
};
#endif
