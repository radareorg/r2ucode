// SPDX-License-Identifier: GPL-2.0-or-later
#include <r_core.h>
#include "amducode.h"

extern RArchPlugin r_arch_plugin_amducode;
extern RAsmPlugin r_asm_plugin_amducode;
extern RBinPlugin r_bin_plugin_amducode;

typedef enum { MODE_TEXT, MODE_JSON, MODE_SCRIPT } Mode;

static void match_json(PJ *j, const AmdPatch *p) {
	r_strf_buffer (16);
	const ut32 stride = amd_stride_of (p);
	pj_ka (j, "matches");
	for (int i = 0; i < amd_slots (p); i++) {
		const int rom = amd_match (p, i);
		if (rom < 0) {
			continue;
		}
		const int handler = amd_handler (p, i);
		pj_o (j);
		pj_kn (j, "slot", i);
		pj_kn (j, "register", amd_zen_family (p->family)? i / 2: i);
		pj_kn (j, "offset", amd_slot_offset (p, i));
		pj_ks (j, "rom", r_strf ("%04x", rom));
		if (handler >= 0) {
			pj_ks (j, "handler", r_strf ("%04x", handler));
			pj_kn (j, "handler_offset", p->code + handler * stride);
		}
		pj_end (j);
	}
	pj_end (j);
}

static void match_text(RCons *cons, const AmdPatch *p) {
	const ut32 stride = amd_stride_of (p);
	for (int i = 0; i < amd_slots (p); i++) {
		const int rom = amd_match (p, i);
		if (rom < 0) {
			continue;
		}
		const int handler = amd_handler (p, i);
		r_cons_printf (cons, "match %d @ 0x%x: ROM 0x%04x", i, amd_slot_offset (p, i), rom);
		if (handler >= 0) {
			r_cons_printf (cons, " -> uc_%04x @ 0x%x", handler, p->code + handler * stride);
		}
		r_cons_newline (cons);
	}
}

// r2 commands for the markup the Ghidra loader adds: a banner, a note on every
// match register and a data reference from a pre-Zen register to its handler.
static void match_script(RCons *cons, const AmdPatch *p) {
	char *describe = amd_describe (p);
	char *fms = amd_fms (p->family, p->model, p->stepping);
	const ut8 *h = p->header;
	r_cons_printf (cons, "CCu AMD microcode patch: %s - %s - build %04x-%02x-%02x @ 0\n", describe, fms,
		r_read_le16 (h), h[3], h[2]);
	free (describe);
	free (fms);
	const ut32 stride = amd_stride_of (p);
	for (int i = 0; i < amd_slots (p); i++) {
		const int rom = amd_match (p, i);
		if (rom < 0) {
			continue;
		}
		const int handler = amd_handler (p, i);
		const ut32 at = amd_slot_offset (p, i);
		if (handler >= 0) {
			const ut32 to = p->code + handler * stride;
			r_cons_printf (cons, "CCu match %d hooks ROM 0x%04x, handler uc_%04x @ 0x%x\n", i, rom, handler, at);
			r_cons_printf (cons, "CCu handler for match %d, ROM 0x%04x @ 0x%x\n", i, rom, to);
			r_cons_printf (cons, "axd 0x%x @ 0x%x\n", to, at);
		} else {
			r_cons_printf (cons, "CCu match %d hooks ROM 0x%04x @ 0x%x\n", i, rom, at);
		}
	}
}

static void inspect(RCons *cons, RBuffer *buf, const AmdPatch *p, Mode mode, ut64 limit) {
	r_strf_buffer (40);
	const bool json = mode == MODE_JSON;
	if (mode == MODE_SCRIPT) {
		match_script (cons, p);
		return;
	}
	const bool triad = amd_triad_family (p->family);
	const unsigned stride = amd_stride_of (p);
	PJ *j = json? pj_new (): NULL;
	if (j) {
		pj_o (j);
		pj_ko (j, "header");
		amd_patch_json (j, p);
		pj_end (j);
		match_json (j, p);
		pj_ka (j, "groups");
	} else {
		char *header = amd_patch_header (p);
		r_cons_print (cons, header);
		free (header);
		match_text (cons, p);
	}
	for (ut32 off = 0; off < p->code_size && off / stride < limit; off += stride) {
		ut8 b[AMD_QUAD];
		if (r_buf_read_at (buf, p->code + off, b, stride) != stride) {
			R_LOG_ERROR ("Cannot read microcode group at 0x%x", p->code + off);
			break;
		}
		if (j) {
			pj_o (j);
			pj_kn (j, "offset", p->code + off);
			pj_ka (j, "ops");
		} else {
			r_cons_printf (cons, "0x%04x ", p->code + off);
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
	const Mode mode = input[5] == 'j'? MODE_JSON: input[5] == '*'? MODE_SCRIPT: MODE_TEXT;
	const char *arg = input + 5 + (mode != MODE_TEXT);
	if (*arg && *arg != ' ' && *arg != '?') {
		return false;
	}
	arg = r_str_trim_head_ro (arg);
	if (*arg && !r_str_isnumber (arg)) {
		r_cons_println (core->cons, "ucode [n]   show header, matches and first n groups (default 4)\n"
			"ucodej [n]  JSON (default all groups)\n"
			"ucode*      r2 commands: comments and hook references");
		return true;
	}
	RBuffer *buf = core->io->desc? r_buf_new_with_io (&core->bin->iob, core->io->desc->fd): NULL;
	AmdPatch patch;
	if (buf && amd_patch_read (buf, &patch)) {
		inspect (core->cons, buf, &patch, mode, *arg? r_num_get (NULL, arg): mode == MODE_JSON? UT64_MAX: 4);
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
		.desc = "AMD microcode patches and ucode[?j*] commands",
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
