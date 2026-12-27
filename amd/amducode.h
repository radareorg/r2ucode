// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef AMDUCODE_H
#define AMDUCODE_H

#include <r_util.h>

enum {
	AMD_HEADER = 32,
	AMD_BODY_HEADER = 8,
	AMD_FRAME = 16,
	AMD_TRIAD = 28,
	AMD_QUAD = 36,
	AMD_MAX_MATCHES = 62,
	AMD_MAX_WARNINGS = 8,
	AMD_WARNING_SIZE = 128
};

// The microarchitecture decides the geometry and instruction encoding.
// Names follow GhidraAmdMicrocode's Microarchitecture enum.
typedef enum {
	AMD_UARCH_UNKNOWN,
	AMD_UARCH_K8, AMD_UARCH_K10, AMD_UARCH_BOBCAT, AMD_UARCH_BULLDOZER,
	AMD_UARCH_PILEDRIVER, AMD_UARCH_STEAMROLLER, AMD_UARCH_EXCAVATOR,
	AMD_UARCH_JAGUAR, AMD_UARCH_PUMA,
	AMD_UARCH_ZEN1, AMD_UARCH_ZEN2, AMD_UARCH_ZEN3, AMD_UARCH_ZEN4,
	AMD_UARCH_ZEN5, AMD_UARCH_ZEN6
} AmdUarch;

typedef struct {
	const char *cpu;
	int signature; // signature block size, 0 on unsigned families
	int matches; // match registers at the start of the body
	// Zen patch RAM sits at the top of the 13-bit micro-address space. Pre-Zen
	// branch targets index the triad array, so their base is 0.
	int ram_base;
	int ram_groups;
} AmdLayout;

// Indexed by the CPU family from the patch level.
static const AmdLayout amd_layouts[] = {
	[0x0f] = { "fam0f", 0, 8, 0, 0 },
	[0x10] = { "fam10", 0, 8, 0, 0 },
	[0x11] = { "fam11", 0, 8, 0, 0 },
	[0x12] = { "fam12", 0, 8, 0, 0 },
	[0x14] = { "fam14", 0, 0, 0, 0 },
	[0x15] = { "fam15", 0, 0, 0, 0 },
	[0x16] = { "fam16", 576, 0, 0, 0 },
	[0x17] = { "fam17", 768, 22, 0x1fc0, 64 },
	[0x19] = { "fam19", 768, 38, 0x1f80, 128 },
	[0x1a] = { "fam1a", 768, 62, 0x1e8f, 369 }
};

static inline ut32 amd_data_offset(const AmdLayout *layout) {
	return AMD_HEADER + (layout->signature? layout->signature + AMD_BODY_HEADER: 0);
}

static inline ut32 amd_code_offset(const AmdLayout *layout) {
	return amd_data_offset (layout) + 4 * layout->matches;
}

// The layout named by an r2 asm.cpu value, or NULL for quad, triad and encrypted.
static inline const AmdLayout *amd_layout(const char *cpu) {
	if (R_STR_ISNOTEMPTY (cpu)) {
		for (size_t i = 0x0f; i < R_ARRAY_SIZE (amd_layouts); i++) {
			if (amd_layouts[i].cpu && !strcmp (cpu, amd_layouts[i].cpu)) {
				return &amd_layouts[i];
			}
		}
	}
	return NULL;
}

// Convert a file address to a code-relative offset. Raw rasm2 input starts at 0.
static inline unsigned amd_stride(const char *cpu, ut64 *offset) {
	if (R_STR_ISEMPTY (cpu) || !strcmp (cpu, "quad")) {
		return AMD_QUAD;
	}
	if (!strcmp (cpu, "triad")) {
		return AMD_TRIAD;
	}
	const AmdLayout *l = amd_layout (cpu);
	if (l && l->matches && *offset >= amd_code_offset (l)) {
		*offset -= amd_code_offset (l);
		return l->signature? AMD_QUAD: AMD_TRIAD;
	}
	return 0;
}

typedef enum {
	AMD_BODY_NONE, // header only: nothing past the header was read
	AMD_BODY_TRIADS, // match registers and obfuscated triads (0x0f-0x12)
	AMD_BODY_QUADS, // match registers and quads (Zen)
	AMD_BODY_FRAME, // 16-byte frame, then unmodeled microcode (0x14, 0x15)
	AMD_BODY_PLAIN, // plaintext, unmodeled (0x16)
	AMD_BODY_ENCRYPTED,
	AMD_BODY_MALFORMED // too short for its family's layout, kept as raw data
} AmdBody;

typedef struct {
	const AmdLayout *layout;
	AmdUarch uarch;
	AmdBody body_kind;
	ut8 header[AMD_HEADER];
	ut8 body[AMD_BODY_HEADER];
	ut32 family, cpuid, size, code_size;
	ut32 id; // identity word at header offset 24, without the 0x14/0x15 encryption bit
	ut32 model, stepping;
	ut32 header_size; // header and signature block
	ut32 data; // body data: after the body header on signed families
	ut32 code; // first micro-op group, 0 without groups
	ut32 groups; // whole groups
	ut32 trailing; // bytes after the last group
	ut32 checksum; // u32 sum of the triad array, valid when has_checksum
	ut32 frame_level; // 0x14, 0x15: patch level copy in the body frame
	int matches; // match registers present in the body
	ut32 mr[AMD_MAX_MATCHES];
	bool encrypted;
	bool anomalous; // patch level with a malformed extended family byte
	bool signature_valid;
	bool has_body_header;
	bool body_header_valid;
	bool whole; // whole groups, followed by nothing or only zero padding on Zen
	bool has_checksum;
	bool frame_readable; // 0x14, 0x15: the frame reads back as plaintext
	int nwarnings;
	char warnings[AMD_MAX_WARNINGS][AMD_WARNING_SIZE];
} AmdPatch;

// Fast structure check, no body analysis. It is what bin check runs.
bool amd_patch_probe(RBuffer *buf, AmdPatch *p);
// Header, body layout and diagnostics. Body problems become warnings.
bool amd_patch_read(RBuffer *buf, AmdPatch *p);

// Processor identity, from AmdCpuid.java and Microarchitecture.java in GhidraAmdMicrocode.
bool amd_known_family(ut32 family);
const char *amd_family_name(ut32 family);
AmdUarch amd_microarch(ut32 family, ut32 model);
const char *amd_uarch_name(AmdUarch uarch);
const char *amd_codename(ut32 family, ut32 model); // NULL when unknown
ut32 amd_id_family(ut32 id);
ut32 amd_id_model(ut32 id);
// Microarchitecture and codename, for example "Zen 1, Pinnacle Ridge".
char *amd_describe(const AmdPatch *p);
// Family, model and stepping, for example "Family 0x17, Model 0x08, Stepping 2".
char *amd_fms(ut32 family, ut32 model, ut32 stepping);

static inline bool amd_triad_family(ut32 family) {
	return family <= 0x12;
}

static inline bool amd_zen_family(ut32 family) {
	return family >= 0x17;
}

static inline ut32 amd_stride_of(const AmdPatch *p) {
	return amd_triad_family (p->family)? AMD_TRIAD: AMD_QUAD;
}

// Header identity layouts, named like the Ghidra structures.
const char *amd_header_kind(ut32 family);
const char *amd_signature_kind(ut32 family);
const char *amd_body_kind(AmdBody kind);

// The patch level of the Zen layout packs the CPUID and a revision.
static inline bool amd_patch_cpuid_family(ut32 family) {
	return family == 0x16 || amd_zen_family (family);
}

// Header identity word of the patch level, or UT32_MAX without one (below family 0x16).
ut32 amd_patch_level_id(const AmdPatch *p);

// Slots are the addresses a match register names: one pre-Zen, two on Zen.
static inline int amd_slots(const AmdPatch *p) {
	return p->matches * (amd_zen_family (p->family)? 2: 1);
}

static inline ut32 amd_slot_offset(const AmdPatch *p, int slot) {
	return p->data + 4 * (amd_zen_family (p->family)? slot / 2: slot);
}

// The ROM micro-address a slot hooks, or -1 when the slot is free.
static inline int amd_match(const AmdPatch *p, int slot) {
	ut32 reg = p->mr[amd_zen_family (p->family)? slot / 2: slot];
	if (amd_zen_family (p->family)) {
		reg >>= (slot & 1) * 14;
		return reg & 0x2000? (int)(reg & 0x1fff): -1;
	}
	return (ut16)reg == 0xffff? -1: (ut16)reg;
}

// A pre-Zen match register redirects its ROM address to the patch triad at
// index 2 * register. Zen has no known handler convention.
static inline int amd_handler(const AmdPatch *p, int slot) {
	if (amd_triad_family (p->family) && amd_match (p, slot) >= 0 && 2 * slot < (int)p->groups) {
		return 2 * slot;
	}
	return -1;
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

// JSON writers shared by iHj and ucodej. They add keys to the current object.
void amd_patch_json(PJ *j, const AmdPatch *p);
// Text header. The first line is the long-standing iH line.
char *amd_patch_header(const AmdPatch *p);

#endif
