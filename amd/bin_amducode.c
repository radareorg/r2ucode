// SPDX-License-Identifier: GPL-2.0-or-later
#include <r_bin.h>
#include "amducode.h"

static bool check(RBinFile *bf, RBuffer *buf) {
	AmdPatch patch;
	return amd_patch_probe (buf, &patch);
}

static bool load(RBinFile *bf, RBuffer *buf, ut64 loadaddr) {
	AmdPatch *p = R_NEW (AmdPatch);
	if (!amd_patch_read (buf, p)) {
		free (p);
		return false;
	}
	bf->bo->bin_obj = p;
	return true;
}

static void destroy(RBinFile *bf) {
	R_FREE (bf->bo->bin_obj);
}

static ut64 baddr(RBinFile *bf) {
	return 0;
}

static RVecRBinString *strings(RBinFile *bf) {
	return NULL;
}

static char *header(RBinFile *bf, int mode) {
	const AmdPatch *p = bf->bo->bin_obj;
	if (mode & R_MODE_JSON) {
		PJ *j = pj_new ();
		pj_o (j);
		amd_patch_json (j, p);
		pj_end (j);
		char *s = r_str_newf ("%s\n", pj_string (j));
		pj_free (j);
		return s;
	}
	return amd_patch_header (p);
}

static RBinInfo *info(RBinFile *bf) {
	const AmdPatch *p = bf->bo->bin_obj;
	const ut8 *h = p->header;
	RBinInfo *i = R_NEW0 (RBinInfo);
	char *describe = amd_describe (p);
	char *fms = amd_fms (p->family, p->model, p->stepping);
	i->file = bf->file? strdup (bf->file): NULL;
	i->type = strdup ("AMD microcode patch");
	i->rclass = strdup ("amducode");
	i->bclass = r_str_newf ("0x%08x", r_read_le32 (h + 4));
	i->machine = r_str_newf ("AMD %s (%s) CPUID 0x%08x", describe, fms, p->cpuid);
	i->subsystem = strdup (amd_uarch_name (p->uarch));
	i->flags = r_str_newf ("build date %04x-%02x-%02x%s", r_read_le16 (h), h[3], h[2],
		p->layout->signature? ", signed": "");
	i->arch = strdup ("amducode");
	i->cpu = strdup (p->encrypted? "encrypted": p->layout->cpu);
	i->bits = 64;
	i->has_va = true;
	i->has_crypto = p->encrypted;
	i->signature = p->layout->signature != 0;
	free (describe);
	free (fms);
	return i;
}

static void section(RBinFile *bf, const char *name, ut32 offset, ut32 size, int perm) {
	if (size) {
		RBinSection *s = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
		s->name = strdup (name);
		s->paddr = s->vaddr = offset;
		s->size = s->vsize = size;
		s->perm = perm;
		s->add = true;
		s->is_data = !(perm & R_PERM_X);
	}
}

static bool sections(RBinFile *bf) {
	const AmdPatch *p = bf->bo->bin_obj;
	const AmdLayout *l = p->layout;
	RVecRBinSection_clear (&bf->bo->sections_vec);
	section (bf, "header", 0, AMD_HEADER, R_PERM_R);
	if (l->signature) {
		// Jaguar keeps an opaque block. Zen holds an RSA-2048 signature, the
		// public key it verifies with and a Montgomery helper derived from it.
		if (p->family == 0x16) {
			section (bf, "signature", AMD_HEADER, l->signature, R_PERM_R);
		} else {
			section (bf, "signature", AMD_HEADER, 256, R_PERM_R);
			section (bf, "modulus", AMD_HEADER + 256, 256, R_PERM_R);
			section (bf, "check", AMD_HEADER + 512, 256, R_PERM_R);
		}
	}
	if (p->body_kind == AMD_BODY_MALFORMED) {
		section (bf, "data", p->header_size, p->size - p->header_size, R_PERM_R);
		return true;
	}
	if (p->has_body_header) {
		section (bf, "body_header", p->header_size, AMD_BODY_HEADER, R_PERM_R);
	}
	switch (p->body_kind) {
	case AMD_BODY_ENCRYPTED:
		section (bf, "encrypted", p->data, p->size - p->data, R_PERM_R);
		break;
	case AMD_BODY_TRIADS:
	case AMD_BODY_QUADS:
		section (bf, "matches", p->data, p->code - p->data, R_PERM_R);
		section (bf, p->body_kind == AMD_BODY_TRIADS? "triads": "quads", p->code, p->code_size, R_PERM_RX);
		section (bf, "padding", p->code + p->code_size, p->trailing, R_PERM_R);
		break;
	case AMD_BODY_FRAME:
		section (bf, "frame", p->data, AMD_FRAME, R_PERM_R);
		section (bf, "data", p->data + AMD_FRAME, p->size - p->data - AMD_FRAME, R_PERM_R);
		break;
	default:
		section (bf, "data", p->data, p->size - p->data, R_PERM_R);
		break;
	}
	return true;
}

static RList *entries(RBinFile *bf) {
	const AmdPatch *p = bf->bo->bin_obj;
	RList *list = r_list_newf (free);
	if (p->code_size) {
		RBinAddr *a = R_NEW0 (RBinAddr);
		a->paddr = a->vaddr = p->code;
		r_list_append (list, a);
	}
	return list;
}

static void symbol(RVecRBinSymbol *syms, const char *type, ut32 ordinal, char *name, ut32 offset, ut32 size) {
	RBinSymbol *s = RVecRBinSymbol_emplace_back (syms);
	s->ordinal = ordinal;
	s->name = r_bin_name_new_from (name);
	s->paddr = s->vaddr = offset;
	s->attr.size = size;
	s->type = type;
}

// Match registers name the ROM micro-addresses the patch takes over. Every group
// is also labeled with its micro-address, as uc_XXXX. On Zen that is the address
// in patch RAM that branch targets name. Pre-Zen branch targets index the triad
// array, so its labels count triads from the first one.
static bool symbols(RBinFile *bf) {
	const AmdPatch *p = bf->bo->bin_obj;
	RVecRBinSymbol *syms = &bf->bo->symbols_vec;
	RVecRBinSymbol_clear (syms);
	for (int slot = 0; slot < amd_slots (p); slot++) {
		int rom = amd_match (p, slot);
		if (rom >= 0) {
			symbol (syms, R_BIN_TYPE_OBJECT_STR, slot, r_str_newf ("match.%d.rom_%04x", slot, rom),
				amd_slot_offset (p, slot), 4);
		}
	}
	const AmdLayout *l = p->layout;
	const ut32 stride = amd_stride_of (p);
	for (ut32 i = 0; i < p->groups && (!l->ram_groups || i < (ut32)l->ram_groups); i++) {
		symbol (syms, R_BIN_TYPE_NOTYPE_STR, 0x100 + i, r_str_newf ("uc_%04x", l->ram_base + i),
			p->code + i * stride, stride);
	}
	return true;
}

static void field(RList *list, const char *name, ut32 off, int size, ut32 value, const char *comment) {
	r_list_append (list, r_bin_field_new (off, off, value, size, name, comment, NULL, false));
}

// Regions the Ghidra structures leave unmodeled. The value is the first dword.
static void raw_field(RList *list, const AmdPatch *p, const char *name, ut32 off, int size) {
	field (list, name, off, size, r_read_le32 (p->header + off), "unmodeled");
}

static RList *fields(RBinFile *bf) {
	r_strf_buffer (96);
	const AmdPatch *p = bf->bo->bin_obj;
	const ut8 *h = p->header;
	const ut32 rev = r_read_le32 (h + 4);
	RList *list = r_list_newf (r_bin_field_free);
	field (list, "date", 0, 4, r_read_le32 (h), r_strf ("%04x-%02x-%02x", r_read_le16 (h), h[3], h[2]));
	if (amd_zen_family (p->family)) {
		field (list, "patch_level", 4, 4, rev, r_strf ("family 0x%02x, rev %u, stepping %u, model 0x%x%x",
			p->family, rev & 0xff, rev >> 8 & 0xf, rev >> 20 & 0xf, rev >> 12 & 0xf));
	} else {
		field (list, "patch_level", 4, 4, rev, r_strf ("family 0x%02x%s", p->family, p->anomalous? " (anomalous)": ""));
	}
	field (list, "loader_id", 8, 2, r_read_le16 (h + 8), NULL);
	if (amd_triad_family (p->family)) {
		field (list, "op_triad_count", 10, 1, h[10], "body length in triads");
		field (list, "init_flag", 11, 1, h[11], "run the patch right after loading");
		field (list, "op_triad_checksum", 12, 4, r_read_le32 (h + 12),
			p->has_checksum? (p->checksum == r_read_le32 (h + 12)? "matches the triads": "does not match the triads"): NULL);
		field (list, "nb_dev_id", 16, 4, r_read_le32 (h + 16), "northbridge device, 0 for any");
		raw_field (list, p, "unknown0", 20, 4);
	} else if (p->family >= 0x19) {
		field (list, "patch_size_units", 10, 2, r_read_le16 (h + 10), "16-byte units, 0 when not declared");
		field (list, "required_patch_level", 12, 4, r_read_le32 (h + 12), "0 when not declared");
		raw_field (list, p, "unknown0", 16, 8);
	} else {
		raw_field (list, p, "unknown0", 10, 14);
	}
	field (list, "processor_rev_id", 24, 2, r_read_le16 (h + 24), r_strf ("CPUID 0x%08x", p->cpuid));
	raw_field (list, p, "unknown1", 26, 6);
	if (p->family == 0x14 || p->family == 0x15) {
		field (list, "encrypted", 24, 2, p->encrypted, "inverse of bit 11");
	}
	if (p->has_body_header) {
		const ut32 off = p->header_size;
		field (list, "init_flag", off, 1, p->body[0], NULL);
		field (list, "encrypted", off + 1, 1, p->body[1], NULL);
		if (p->family == 0x1a) {
			field (list, "body_loader_id", off + 2, 2, r_read_le16 (p->body + 2), "copy of the header loader id");
		} else {
			field (list, "unknown", off + 2, 2, r_read_le16 (p->body + 2), "zero across the corpus");
		}
		field (list, "body_patch_level", off + 4, 4, r_read_le32 (p->body + 4), "mirrors the header patch level");
	} else if ((p->family == 0x14 || p->family == 0x15) && p->body_kind == AMD_BODY_FRAME) {
		field (list, "body_patch_level", p->data + 12, 4, p->frame_level, p->frame_readable? "mirrors the header patch level": NULL);
	}
	return list;
}

RBinPlugin r_bin_plugin_amducode = {
	.meta = {
		.name = "amducode",
		.desc = "AMD microcode patch",
		.license = "GPL-2.0-or-later",
	},
	.check = check,
	.load = load,
	.destroy = destroy,
	.baddr = baddr,
	.info = info,
	.header = header,
	.strings = strings,
	.sections_vec = sections,
	.symbols_vec = symbols,
	.entries = entries,
	.fields = fields,
};
