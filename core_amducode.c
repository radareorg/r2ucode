// SPDX-License-Identifier: GPL-2.0-or-later
#include <r_core.h>
#include "amducode.h"

extern RArchPlugin r_arch_plugin_amducode;
extern RAsmPlugin r_asm_plugin_amducode;
extern RBinPlugin r_bin_plugin_amducode;

static void inspect(RCons *cons, RBuffer *buf, const AmdPatch *p, bool json, ut64 limit) {
	r_strf_buffer (40);
	const ut8 *h = p->header;
	const bool triad = p->family <= 0x12;
	const unsigned stride = triad? AMD_TRIAD: AMD_QUAD;
	const ut32 code = amd_code_offset (p->layout);
	PJ *j = json? pj_new (): NULL;
	if (j) {
		pj_o (j);
		pj_ko (j, "header");
		pj_ks (j, "family", r_strf ("%02x", p->family));
		pj_ks (j, "cpuid", r_strf ("%08x", p->cpuid));
		pj_ks (j, "revision", r_strf ("%08x", r_read_le32 (h + 4)));
		pj_ks (j, "date", r_strf ("%04x-%02x-%02x", r_read_le16 (h), h[3], h[2]));
		pj_ks (j, "loader", r_strf ("%04x", r_read_le16 (h + 8)));
		pj_kn (j, "size", p->size);
		pj_kn (j, "signature", p->layout->signature);
		pj_kn (j, "data", amd_data_offset (p->layout));
		pj_kb (j, "encrypted", p->encrypted);
		if (triad || p->layout->signature) {
			pj_kn (j, "init", triad? h[11]: p->body[0]);
		}
		if (triad || (p->family >= 0x19 && r_read_le32 (h + 12))) {
			pj_ks (j, triad? "checksum": "required", r_strf ("%08x", r_read_le32 (h + 12)));
		}
		pj_end (j);
		pj_ka (j, "matches");
	} else {
		r_cons_printf (cons, "AMD family %02x CPUID %08x rev %08x %04x-%02x-%02x loader %04x%s",
			p->family, p->cpuid, r_read_le32 (h + 4), r_read_le16 (h), h[3], h[2],
			r_read_le16 (h + 8), p->encrypted? " encrypted": "");
	}
	bool first = true;
	for (int i = 0; i < amd_slots (p); i++) {
		int rom = amd_match (p, buf, i);
		if (rom < 0) {
			continue;
		}
		if (j) {
			pj_o (j);
			pj_kn (j, "slot", i);
			pj_ks (j, "rom", r_strf ("%04x", rom));
			pj_end (j);
		} else {
			r_cons_printf (cons, "%s %d=0x%04x", first? "\nROM": "", i, rom);
			first = false;
		}
	}
	if (j) {
		pj_end (j);
		pj_ka (j, "groups");
	} else {
		r_cons_newline (cons);
	}
	for (ut32 off = 0; off < p->code_size && off / stride < limit; off += stride) {
		ut8 b[AMD_QUAD];
		if (r_buf_read_at (buf, code + off, b, stride) != stride) {
			R_LOG_ERROR ("Cannot read microcode group at 0x%x", code + off);
			break;
		}
		if (j) {
			pj_o (j);
			pj_kn (j, "offset", code + off);
			pj_ka (j, "ops");
		} else {
			r_cons_printf (cons, "0x%04x ", code + off);
		}
		unsigned i;
		for (i = 0; i < stride - 4; i += 8) {
			ut64 v = amd_word (b + i, off + i, triad, false);
			if (j) {
				pj_s (j, r_strf ("%016" PFMT64x, v));
			} else {
				r_cons_printf (cons, " %016" PFMT64x, v);
			}
		}
		ut32 seq = amd_word (b + i, off + i, triad, true);
		if (j) {
			pj_end (j);
			pj_ks (j, "seq", r_strf ("%08x", seq));
			pj_end (j);
		} else {
			r_cons_printf (cons, "  seq %08x\n", seq);
		}
	}
	if (j) {
		pj_end (j);
		pj_end (j);
		r_cons_println (cons, pj_string (j));
		pj_free (j);
	}
}

static bool call(RCorePluginSession *s, const char *input) {
	if (strncmp (input, "ucode", 5)) {
		return false;
	}
	RCore *core = s->core;
	const bool json = input[5] == 'j';
	const char *arg = input + 5 + json;
	if (*arg && *arg != ' ' && *arg != '?') {
		return false;
	}
	arg = r_str_trim_head_ro (arg);
	if (*arg && !r_str_isnumber (arg)) {
		r_cons_println (core->cons, "ucode [n]   show header, matches and first n groups (default 4)\n"
			"ucodej [n]  JSON (default all groups)");
		return true;
	}
	RBuffer *buf = core->io->desc? r_buf_new_with_io (&core->bin->iob, core->io->desc->fd): NULL;
	AmdPatch patch;
	if (buf && amd_patch_read (buf, &patch)) {
		inspect (core->cons, buf, &patch, json, *arg? r_num_get (NULL, arg): json? UT64_MAX: 4);
	} else {
		R_LOG_ERROR ("Invalid AMD microcode patch");
	}
	r_unref (buf);
	return true;
}

static bool init(RCorePluginSession *s) {
	RCore *core = s->core;
	if (!r_bin_plugin_add (core->bin, &r_bin_plugin_amducode)) {
		return false;
	}
	if (!r_arch_plugin_add (core->anal->arch, &r_arch_plugin_amducode)) {
		r_bin_plugin_remove (core->bin, &r_bin_plugin_amducode);
		return false;
	}
	if (!r_asm_plugin_add (core->rasm, &r_asm_plugin_amducode)) {
		r_arch_plugin_remove (core->anal->arch, &r_arch_plugin_amducode);
		r_bin_plugin_remove (core->bin, &r_bin_plugin_amducode);
		return false;
	}
	// Lowercase -i runs after file detection. Re-probe only a raw AMD patch.
	RBinFile *bf = r_bin_cur (core->bin);
	RBinPlugin *plugin = r_bin_file_cur_plugin (bf);
	if (plugin && !strcmp (plugin->meta.name, "null") && r_bin_plugin_amducode.check (bf, bf->buf)) {
		r_core_cmd0 (core, "obf");
	}
	return true;
}

static bool fini(RCorePluginSession *s) {
	RCore *core = s->core;
	r_asm_plugin_remove (core->rasm, &r_asm_plugin_amducode);
	r_arch_plugin_remove (core->anal->arch, &r_arch_plugin_amducode);
	// Removing a bin plugin clears the file's plugin pointer before destroy.
	RListIter *it;
	RBinFile *bf;
	r_list_foreach (core->bin->binfiles, it, bf) {
		RBinPlugin *bp = r_bin_file_cur_plugin (bf);
		if (bp && bp->destroy == r_bin_plugin_amducode.destroy) {
			bp->destroy (bf);
		}
	}
	return r_bin_plugin_remove (core->bin, &r_bin_plugin_amducode);
}

static RCorePlugin core_plugin = {
	.meta = {
		.name = "amducode",
		.desc = "AMD microcode patches and ucode[?j] commands",
		.license = "GPL-2.0-or-later",
	},
	.init = init,
	.fini = fini,
	.call = call,
};

R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &core_plugin,
	.version = R2_VERSION
};
