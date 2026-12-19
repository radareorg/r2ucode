// SPDX-License-Identifier: GPL-2.0-or-later
#include <r_bin.h>
#include "amducode.h"

typedef struct {
	const AmdLayout *layout;
	ut8 header[AMD_HEADER];
	ut8 body[AMD_BODY_HEADER];
	ut32 family, cpuid, size, code_size;
	bool encrypted;
} AmdPatch;

static bool parse(RBuffer *buf, AmdPatch *p) {
	ut64 size = r_buf_size (buf);
	ut8 *h = p->header;
	if (size <= AMD_HEADER || size > 0xffff * 16 ||
			r_buf_read_at (buf, 0, h, AMD_HEADER) != AMD_HEADER) {
		return false;
	}
	// No magic. Check the packed BCD date and the 0x80xx loader ID.
	// One Llano build has month 13, so don't require a calendar date.
	if (h[1] != 0x20 || !h[2] || !h[3] || h[9] != 0x80) {
		return false;
	}
	for (int i = 0; i < 4; i++) {
		if ((h[i] & 15) > 9 || (h[i] >> 4) > 9) {
			return false;
		}
	}
	ut32 rev = r_read_le32 (h + 4);
	// Two K8 updates have an anomalous extended family byte.
	ut32 family = (rev == 0x02000008 || rev == 0xc0012102)? 0x0f: 0x0f + h[7];
	if (family >= R_ARRAY_SIZE (amd_layouts) || !amd_layouts[family].cpu) {
		return false;
	}
	const AmdLayout *layout = &amd_layouts[family];
	p->layout = layout;
	p->family = family;
	p->size = size;
	ut32 id = r_read_le16 (h + 24);
	ut32 data = amd_data_offset (layout);
	if (size <= data) {
		return false;
	}
	if (family <= 0x12) {
		if (!h[10] || size != amd_code_offset (layout) + h[10] * AMD_TRIAD) {
			return false;
		}
	} else if (family <= 0x15) {
		p->encrypted = !(id & 0x800);
		id &= ~0x800;
		if (!p->encrypted && (size < data + 16 || r_buf_read_le32_at (buf, data + 12) != rev)) {
			return false;
		}
	} else {
		ut32 declared = r_read_le16 (h + 10) * 16;
		if (family >= 0x19 && declared && declared != size) {
			return false;
		}
		if (r_buf_read_at (buf, data - AMD_BODY_HEADER, p->body, AMD_BODY_HEADER) != AMD_BODY_HEADER ||
				p->body[1] > 1 || r_read_le32 (p->body + 4) != rev) {
			return false;
		}
		p->encrypted = p->body[1];
	}
	p->cpuid = ((id & 0xff00) << 8) | 0xf00 | (id & 0xff);
	if (layout->matches && !p->encrypted) {
		ut32 code = amd_code_offset (layout);
		unsigned stride = family <= 0x12? AMD_TRIAD: AMD_QUAD;
		if (size < code + stride || (family != 0x1a && (size - code) % stride)) {
			return false;
		}
		p->code_size = size - code;
	}
	return true;
}

static bool check(RBinFile *bf, RBuffer *buf) {
	AmdPatch patch = {0};
	return parse (buf, &patch);
}

static bool load(RBinFile *bf, RBuffer *buf, ut64 loadaddr) {
	AmdPatch *p = R_NEW0 (AmdPatch);
	if (!parse (buf, p)) {
		free (p);
		return false;
	}
	if (p->code_size && p->family >= 0x17) {
		// An idle quad contains NOPs. The first zero quad starts the padding.
		ut32 code = amd_code_offset (p->layout);
		ut8 quad[AMD_QUAD];
		ut32 n = 0;
		while (n + AMD_QUAD <= p->code_size) {
			if (r_buf_read_at (buf, code + n, quad, AMD_QUAD) != AMD_QUAD) {
				free (p);
				return false;
			}
			if (r_mem_is_zero (quad, AMD_QUAD)) {
				break;
			}
			n += AMD_QUAD;
		}
		p->code_size = n;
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
	const ut8 *h = p->header;
	const char *fmt = mode & R_MODE_JSON
		? "{\"family\":\"%02x\",\"cpuid\":\"%08x\",\"revision\":\"%08x\",\"date\":\"%04x-%02x-%02x\","
		  "\"loader\":\"%04x\",\"encrypted\":%s,\"groups\":%u}\n"
		: "AMD family %02x CPUID %08x rev %08x %04x-%02x-%02x loader %04x encrypted %s groups %u\n";
	return r_str_newf (fmt, p->family, p->cpuid, r_read_le32 (h + 4), r_read_le16 (h), h[3], h[2],
		r_read_le16 (h + 8), r_str_bool (p->encrypted), p->code_size / (p->family <= 0x12? AMD_TRIAD: AMD_QUAD));
}

static RBinInfo *info(RBinFile *bf) {
	const AmdPatch *p = bf->bo->bin_obj;
	RBinInfo *i = R_NEW0 (RBinInfo);
	i->file = bf->file? strdup (bf->file): NULL;
	i->type = strdup ("AMD microcode patch");
	i->rclass = strdup ("amducode");
	i->bclass = r_str_newf ("0x%08x", r_read_le32 (p->header + 4));
	i->machine = r_str_newf ("AMD family 0x%02x CPUID 0x%08x", p->family, p->cpuid);
	i->arch = strdup ("amducode");
	i->cpu = strdup (p->encrypted? "encrypted": p->layout->cpu);
	i->bits = 64;
	i->has_va = true;
	i->has_crypto = p->encrypted;
	i->signature = p->layout->signature != 0;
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
	ut32 data = amd_data_offset (l);
	RVecRBinSection_clear (&bf->bo->sections_vec);
	section (bf, "header", 0, AMD_HEADER, R_PERM_R);
	if (l->signature) {
		section (bf, "signature", AMD_HEADER, l->signature, R_PERM_R);
		section (bf, "body_header", AMD_HEADER + l->signature, AMD_BODY_HEADER, R_PERM_R);
	}
	if (p->encrypted) {
		section (bf, "encrypted", data, p->size - data, R_PERM_R);
	} else if (l->matches) {
		ut32 code = amd_code_offset (l);
		section (bf, "matches", data, code - data, R_PERM_R);
		section (bf, p->family <= 0x12? "triads": "quads", code, p->code_size, R_PERM_RX);
		ut32 end = code + p->code_size;
		section (bf, "padding", end, p->size - end, R_PERM_R);
	} else {
		if (p->family <= 0x15) {
			section (bf, "frame", data, 16, R_PERM_R);
			data += 16;
		}
		section (bf, "data", data, p->size - data, R_PERM_R);
	}
	return true;
}

static RList *entries(RBinFile *bf) {
	const AmdPatch *p = bf->bo->bin_obj;
	RList *list = r_list_newf (free);
	if (p->code_size) {
		RBinAddr *a = R_NEW0 (RBinAddr);
		a->paddr = a->vaddr = amd_code_offset (p->layout);
		r_list_append (list, a);
	}
	return list;
}

static bool symbols(RBinFile *bf) {
	const AmdPatch *p = bf->bo->bin_obj;
	RVecRBinSymbol *syms = &bf->bo->symbols_vec;
	RVecRBinSymbol_clear (syms);
	if (p->encrypted) {
		return true;
	}
	const bool zen = p->family >= 0x17;
	for (int i = 0; i < p->layout->matches; i++) {
		ut32 off = amd_data_offset (p->layout) + 4 * i;
		ut32 reg = r_buf_read_le32_at (bf->buf, off);
		for (int j = 0; j < (zen? 2: 1); j++, reg >>= 14) {
			ut32 rom = reg & (zen? 0x1fff: 0xffff);
			if (zen? !(reg & 0x2000): rom == 0xffff) {
				continue;
			}
			RBinSymbol *s = RVecRBinSymbol_emplace_back (syms);
			s->ordinal = zen? 2 * i + j: i;
			s->name = r_bin_name_new_from (r_str_newf ("match.%u.rom_%04x", s->ordinal, rom));
			s->paddr = s->vaddr = off;
			s->attr.size = 4;
			s->type = R_BIN_TYPE_OBJECT_STR;
		}
	}
	return true;
}

static void field(RList *list, const char *name, ut32 off, int size, ut32 value, const char *comment) {
	r_list_append (list, r_bin_field_new (off, off, value, size, name, comment, NULL, false));
}

static RList *fields(RBinFile *bf) {
	r_strf_buffer (32);
	const AmdPatch *p = bf->bo->bin_obj;
	const ut8 *h = p->header;
	RList *list = r_list_newf (r_bin_field_free);
	field (list, "date", 0, 4, r_read_le32 (h), r_strf ("%04x-%02x-%02x", r_read_le16 (h), h[3], h[2]));
	field (list, "patch_level", 4, 4, r_read_le32 (h + 4), r_strf ("family 0x%02x", p->family));
	field (list, "loader_id", 8, 2, r_read_le16 (h + 8), NULL);
	if (p->family <= 0x12) {
		field (list, "op_triad_count", 10, 1, h[10], NULL);
		field (list, "init_flag", 11, 1, h[11], NULL);
		field (list, "op_triad_checksum", 12, 4, r_read_le32 (h + 12), NULL);
		field (list, "nb_dev_id", 16, 4, r_read_le32 (h + 16), NULL);
	} else if (p->family >= 0x19) {
		field (list, "patch_size_units", 10, 2, r_read_le16 (h + 10), "16-byte units");
		field (list, "required_patch_level", 12, 4, r_read_le32 (h + 12), NULL);
	}
	field (list, "processor_rev_id", 24, 2, r_read_le16 (h + 24), r_strf ("CPUID 0x%08x", p->cpuid));
	if (p->layout->signature) {
		ut32 off = AMD_HEADER + p->layout->signature;
		field (list, "init_flag", off, 1, p->body[0], NULL);
		field (list, "encrypted", off + 1, 1, p->encrypted, NULL);
		if (p->family == 0x1a) {
			field (list, "body_loader_id", off + 2, 2, r_read_le16 (p->body + 2), NULL);
		}
		field (list, "body_patch_level", off + 4, 4, r_read_le32 (p->body + 4), NULL);
	} else if (p->family >= 0x14) {
		field (list, "encrypted", 24, 2, p->encrypted, "inverse of bit 11");
		if (!p->encrypted) {
			field (list, "body_patch_level", AMD_HEADER + 12, 4, r_read_le32 (h + 4), NULL);
		}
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

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_BIN,
	.data = &r_bin_plugin_amducode,
	.version = R2_VERSION
};
#endif
