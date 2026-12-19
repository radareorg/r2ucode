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

typedef struct {
	const AmdLayout *layout;
	ut8 header[AMD_HEADER];
	ut8 body[AMD_BODY_HEADER];
	ut32 family, cpuid, size, code_size;
	bool encrypted;
} AmdPatch;

bool amd_patch_read(RBuffer *buf, AmdPatch *p);

static inline int amd_slots(const AmdPatch *p) {
	return p->encrypted? 0: p->layout->matches * (p->family >= 0x17? 2: 1);
}

static inline ut32 amd_slot_offset(const AmdPatch *p, int slot) {
	return amd_data_offset (p->layout) + 4 * (p->family >= 0x17? slot / 2: slot);
}

static inline int amd_match(const AmdPatch *p, RBuffer *buf, int slot) {
	ut32 reg = r_buf_read_le32_at (buf, amd_slot_offset (p, slot));
	if (p->family >= 0x17) {
		reg >>= (slot & 1) * 14;
		return reg & 0x2000? (int)(reg & 0x1fff): -1;
	}
	return (ut16)reg == 0xffff? -1: (ut16)reg;
}

// Each pre-Zen dword is rotated by its word index in the triad array.
static inline ut32 triad_word(const ut8 *bytes, unsigned index) {
	ut32 v = ~r_read_le32 (bytes);
	return (v >> (index & 31)) | (v << ((-index) & 31));
}

static inline ut64 amd_word(const ut8 *b, ut64 offset, bool triad, bool seq) {
	if (!triad) {
		return seq? r_read_le32 (b): r_read_le64 (b);
	}
	unsigned index = offset / 4;
	ut64 lo = triad_word (b, index);
	return seq? lo: lo | ((ut64)triad_word (b + 4, index + 1) << 32);
}

#endif
