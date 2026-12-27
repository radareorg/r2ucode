// SPDX-License-Identifier: GPL-2.0-or-later
// Processor identity. The tables come from AmdCpuid.java and Microarchitecture.java
// in GhidraAmdMicrocode by Antonio Vázquez Blanco,
// https://github.com/amd-zenith/GhidraAmdMicrocode
#include "amducode.h"

static const struct {
	ut8 family;
	const char *name;
} family_names[] = {
	{ 0x0f, "K8" }, { 0x10, "K10" }, { 0x11, "Turion" }, { 0x12, "Fusion" },
	{ 0x14, "Bobcat" }, { 0x15, "Bulldozer" }, { 0x16, "Jaguar/Puma" },
	{ 0x17, "Zen/Zen+/Zen2" }, { 0x19, "Zen3/Zen3+/Zen4" }, { 0x1a, "Zen5/Zen6" }
};

static const char *const uarch_names[] = {
	[AMD_UARCH_UNKNOWN] = "Unknown",
	[AMD_UARCH_K8] = "K8", [AMD_UARCH_K10] = "K10", [AMD_UARCH_BOBCAT] = "Bobcat",
	[AMD_UARCH_BULLDOZER] = "Bulldozer", [AMD_UARCH_PILEDRIVER] = "Piledriver",
	[AMD_UARCH_STEAMROLLER] = "Steamroller", [AMD_UARCH_EXCAVATOR] = "Excavator",
	[AMD_UARCH_JAGUAR] = "Jaguar", [AMD_UARCH_PUMA] = "Puma",
	[AMD_UARCH_ZEN1] = "Zen 1", [AMD_UARCH_ZEN2] = "Zen 2", [AMD_UARCH_ZEN3] = "Zen 3",
	[AMD_UARCH_ZEN4] = "Zen 4", [AMD_UARCH_ZEN5] = "Zen 5", [AMD_UARCH_ZEN6] = "Zen 6"
};

// Inclusive model ranges, searched in order. Zen+ is folded into Zen and the
// area-optimised c cores into their base generation. Family 0x11 uses K8 cores
// and family 0x12 uses K10 cores. The last family 0x17 entry catches every other
// model, because the whole family shares the Zen 1 and Zen 2 microcode ISA.
static const struct {
	ut8 family, lo, hi;
	AmdUarch uarch;
} uarch_ranges[] = {
	{ 0x0f, 0x00, 0xff, AMD_UARCH_K8 },
	{ 0x10, 0x00, 0xff, AMD_UARCH_K10 },
	{ 0x11, 0x00, 0xff, AMD_UARCH_K8 },
	{ 0x12, 0x00, 0xff, AMD_UARCH_K10 },
	{ 0x14, 0x00, 0xff, AMD_UARCH_BOBCAT },
	{ 0x15, 0x00, 0x01, AMD_UARCH_BULLDOZER },
	{ 0x15, 0x02, 0x02, AMD_UARCH_PILEDRIVER },
	{ 0x15, 0x10, 0x1f, AMD_UARCH_PILEDRIVER },
	{ 0x15, 0x30, 0x3f, AMD_UARCH_STEAMROLLER },
	{ 0x15, 0x60, 0x7f, AMD_UARCH_EXCAVATOR },
	{ 0x16, 0x00, 0x0f, AMD_UARCH_JAGUAR },
	{ 0x16, 0x30, 0x3f, AMD_UARCH_PUMA },
	{ 0x17, 0x00, 0x2f, AMD_UARCH_ZEN1 },
	{ 0x17, 0x50, 0x5f, AMD_UARCH_ZEN1 },
	{ 0x17, 0x30, 0x4f, AMD_UARCH_ZEN2 },
	{ 0x17, 0x60, 0x7f, AMD_UARCH_ZEN2 },
	{ 0x17, 0x90, 0x91, AMD_UARCH_ZEN2 },
	{ 0x17, 0xa0, 0xaf, AMD_UARCH_ZEN2 },
	{ 0x17, 0x00, 0xff, AMD_UARCH_ZEN2 },
	{ 0x19, 0x00, 0x0f, AMD_UARCH_ZEN3 },
	{ 0x19, 0x20, 0x5f, AMD_UARCH_ZEN3 },
	{ 0x19, 0x10, 0x1f, AMD_UARCH_ZEN4 },
	{ 0x19, 0x60, 0xaf, AMD_UARCH_ZEN4 },
	{ 0x1a, 0x00, 0x2f, AMD_UARCH_ZEN5 },
	{ 0x1a, 0x40, 0x4f, AMD_UARCH_ZEN5 },
	{ 0x1a, 0x60, 0x7f, AMD_UARCH_ZEN5 },
	{ 0x1a, 0x50, 0x5f, AMD_UARCH_ZEN6 },
	{ 0x1a, 0x80, 0xaf, AMD_UARCH_ZEN6 },
	{ 0x1a, 0xc0, 0xef, AMD_UARCH_ZEN6 }
};

// Exact model matches only: a model between two entries has no codename.
static const struct {
	ut8 family, model;
	const char *name;
} codenames[] = {
	{ 0x10, 0x02, "Barcelona/Agena" }, { 0x10, 0x04, "Shanghai" },
	{ 0x10, 0x08, "Istanbul/Lisbon" }, { 0x10, 0x0a, "Thuban/Zosma" },
	{ 0x11, 0x03, "Griffin" },
	{ 0x12, 0x00, "Llano" }, { 0x12, 0x01, "Llano" },
	{ 0x14, 0x00, "Ontario/Zacate" }, { 0x14, 0x01, "Ontario/Zacate" }, { 0x14, 0x02, "Ontario/Zacate" },
	{ 0x15, 0x00, "Zambezi" }, { 0x15, 0x01, "Zambezi" }, { 0x15, 0x02, "Vishera" },
	{ 0x15, 0x10, "Trinity" }, { 0x15, 0x30, "Kaveri" }, { 0x15, 0x60, "Carrizo" },
	{ 0x15, 0x70, "Stoney Ridge" },
	{ 0x16, 0x00, "Kabini/Temash" }, { 0x16, 0x30, "Beema/Mullins" },
	{ 0x17, 0x00, "Naples/Summit Ridge" }, { 0x17, 0x01, "Naples/Summit Ridge" },
	{ 0x17, 0x08, "Pinnacle Ridge" }, { 0x17, 0x11, "Raven Ridge" },
	{ 0x17, 0x18, "Picasso" }, { 0x17, 0x20, "Dali" },
	{ 0x17, 0x30, "Rome/Castle Peak" }, { 0x17, 0x31, "Rome/Castle Peak" },
	{ 0x17, 0x60, "Renoir" }, { 0x17, 0x68, "Lucienne" },
	{ 0x17, 0x70, "Matisse" }, { 0x17, 0x71, "Matisse" },
	{ 0x17, 0x90, "Van Gogh" }, { 0x17, 0x91, "Van Gogh" }, { 0x17, 0xa0, "Mendocino" },
	{ 0x19, 0x00, "Milan" }, { 0x19, 0x01, "Milan" }, { 0x19, 0x08, "Chagall" },
	{ 0x19, 0x10, "Genoa" }, { 0x19, 0x11, "Genoa" }, { 0x19, 0x18, "Storm Peak" },
	{ 0x19, 0x20, "Vermeer" }, { 0x19, 0x21, "Vermeer" },
	{ 0x19, 0x40, "Rembrandt" }, { 0x19, 0x44, "Rembrandt" }, { 0x19, 0x50, "Cezanne/Barcelo" },
	{ 0x19, 0x60, "Raphael" }, { 0x19, 0x61, "Raphael" },
	{ 0x19, 0x70, "Phoenix" }, { 0x19, 0x74, "Phoenix" }, { 0x19, 0x75, "Phoenix" },
	{ 0x19, 0x78, "Phoenix 2" }, { 0x19, 0x7c, "Phoenix 2" },
	{ 0x19, 0xa0, "Bergamo/Siena" },
	{ 0x1a, 0x00, "Turin" }, { 0x1a, 0x01, "Turin" }, { 0x1a, 0x02, "Turin" },
	{ 0x1a, 0x08, "Shimada Peak" },
	{ 0x1a, 0x10, "Turin Dense" }, { 0x1a, 0x11, "Turin Dense" },
	{ 0x1a, 0x24, "Strix Point" }, { 0x1a, 0x44, "Granite Ridge" },
	{ 0x1a, 0x60, "Krackan Point" }, { 0x1a, 0x68, "Krackan Point 2" },
	{ 0x1a, 0x70, "Strix Halo" }
};

const char *amd_family_name(ut32 family) {
	for (size_t i = 0; i < R_ARRAY_SIZE (family_names); i++) {
		if (family_names[i].family == family) {
			return family_names[i].name;
		}
	}
	return NULL;
}

bool amd_known_family(ut32 family) {
	return amd_family_name (family) != NULL;
}

AmdUarch amd_microarch(ut32 family, ut32 model) {
	for (size_t i = 0; i < R_ARRAY_SIZE (uarch_ranges); i++) {
		if (uarch_ranges[i].family == family && model >= uarch_ranges[i].lo && model <= uarch_ranges[i].hi) {
			return uarch_ranges[i].uarch;
		}
	}
	return AMD_UARCH_UNKNOWN;
}

const char *amd_uarch_name(AmdUarch uarch) {
	return uarch_names[uarch];
}

const char *amd_codename(ut32 family, ut32 model) {
	for (size_t i = 0; i < R_ARRAY_SIZE (codenames); i++) {
		if (codenames[i].family == family && codenames[i].model == model) {
			return codenames[i].name;
		}
	}
	return NULL;
}

// The packed identity word is stepping:4 model:4 extmodel:4 extfamily:4, and the base family is 0xf.
ut32 amd_id_family(ut32 id) {
	return 0x0f + ((id >> 12) & 0xf);
}

ut32 amd_id_model(ut32 id) {
	return (id >> 4 & 0xf) | ((id >> 8 & 0xf) << 4);
}

char *amd_describe(const AmdPatch *p) {
	const char *head = p->uarch == AMD_UARCH_UNKNOWN? amd_family_name (p->family): amd_uarch_name (p->uarch);
	const char *code = amd_codename (p->family, p->model);
	return r_str_newf ("%s%s%s", head? head: "Unknown", code? ", ": "", code? code: "");
}

char *amd_fms(ut32 family, ut32 model, ut32 stepping) {
	return r_str_newf ("Family 0x%02X, Model 0x%02X, Stepping %u", family, model, stepping);
}

// The patch level packs a CPUID from family 0x16 on. Jaguar keeps the extended
// model in the low nibble of byte 2 and Zen in the high nibble. Earlier families
// use an opaque counter.
ut32 amd_patch_level_id(const AmdPatch *p) {
	if (!amd_patch_cpuid_family (p->family)) {
		return UT32_MAX;
	}
	ut32 rev = r_read_le32 (p->header + 4);
	ut32 byte2 = rev >> 16 & 0xff;
	ut32 ext_model = p->family == 0x16? byte2 & 0xf: byte2 >> 4;
	return ((p->family - 0x0f) << 12) | (ext_model << 8) | (rev >> 8 & 0xff);
}

const char *amd_header_kind(ut32 family) {
	if (amd_triad_family (family)) {
		return "fam0fto12";
	}
	if (family == 0x14 || family == 0x15) {
		return "fam14to15";
	}
	return family >= 0x19? "fam19to1a": "default";
}

const char *amd_signature_kind(ut32 family) {
	return family == 0x16? "fam16": amd_zen_family (family)? "fam17plus": "none";
}

const char *amd_body_kind(AmdBody kind) {
	static const char *const names[] = {
		[AMD_BODY_NONE] = "none", [AMD_BODY_TRIADS] = "fam0fto12", [AMD_BODY_QUADS] = "fam17plus",
		[AMD_BODY_FRAME] = "fam14to15", [AMD_BODY_PLAIN] = "plaintext",
		[AMD_BODY_ENCRYPTED] = "encrypted", [AMD_BODY_MALFORMED] = "malformed"
	};
	return names[kind];
}
