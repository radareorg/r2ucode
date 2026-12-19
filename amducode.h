// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef AMDUCODE_H
#define AMDUCODE_H

#include <r_util.h>

enum {
	AMD_HEADER = 32,
	AMD_BODY_HEADER = 8,
	AMD_TRIAD = 28,
	AMD_QUAD = 36
};

typedef struct {
	const char *cpu;
	int signature;
	int matches;
} AmdLayout;

// Indexed by the CPU family from the patch level.
static const AmdLayout amd_layouts[] = {
	[0x0f] = { "fam0f", 0, 8 },
	[0x10] = { "fam10", 0, 8 },
	[0x11] = { "fam11", 0, 8 },
	[0x12] = { "fam12", 0, 8 },
	[0x14] = { "fam14", 0, 0 },
	[0x15] = { "fam15", 0, 0 },
	[0x16] = { "fam16", 576, 0 },
	[0x17] = { "fam17", 768, 22 },
	[0x19] = { "fam19", 768, 38 },
	[0x1a] = { "fam1a", 768, 62 }
};

static inline ut32 amd_data_offset(const AmdLayout *layout) {
	return AMD_HEADER + (layout->signature? layout->signature + AMD_BODY_HEADER: 0);
}

static inline ut32 amd_code_offset(const AmdLayout *layout) {
	return amd_data_offset (layout) + 4 * layout->matches;
}

// Convert a file address to a code-relative offset. Raw rasm2 input starts at 0.
static inline unsigned amd_stride(const char *cpu, ut64 *offset) {
	if (R_STR_ISEMPTY (cpu) || !strcmp (cpu, "quad")) {
		return AMD_QUAD;
	}
	if (!strcmp (cpu, "triad")) {
		return AMD_TRIAD;
	}
	for (size_t i = 0x0f; i < R_ARRAY_SIZE (amd_layouts); i++) {
		const AmdLayout *l = &amd_layouts[i];
		if (l->matches && !strcmp (cpu, l->cpu) && *offset >= amd_code_offset (l)) {
			*offset -= amd_code_offset (l);
			return l->signature? AMD_QUAD: AMD_TRIAD;
		}
	}
	return 0;
}

#endif
