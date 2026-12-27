// SPDX-License-Identifier: GPL-2.0-or-later
#include <r_asm.h>
#include "amducode.h"

static const char *infix(const char *name) {
	static const struct { const char *name, *symbol; } ops[] = {
		{ "add", "+" }, { "adc", "+" }, { "sub", "-" }, { "sub2", "-" },
		{ "sbb", "-" }, { "xor", "^" }, { "or", "|" }, { "and", "&" }, { "and2", "&" },
		{ "imul", "*" }, { "mul", "*" }, { "mulel", "*" }, { "shl", "<<" },
		{ "shr", ">>" }, { "sll", "<<" }, { "srl", ">>" }
	};
	for (size_t i = 0; i < R_ARRAY_SIZE (ops); i++) {
		if (!strcmp (name, ops[i].name)) {
			return ops[i].symbol;
		}
	}
	return NULL;
}

static const char *condition(const char *cc, bool native) {
	static const struct { const char *cc, *expr, *micro; } tests[] = {
		{ "z", "zf", "uzf" }, { "nz", "!zf", "!uzf" },
		{ "b", "cf", "ucf" }, { "nb", "!cf", "!ucf" },
		{ "be", "cf || zf", "ucf || uzf" }, { "a", "!cf && !zf", "!ucf && !uzf" },
		{ "l", "sf != of", NULL }, { "ge", "sf == of", NULL },
		{ "le", "zf || sf != of", "uzf || sf != of" },
		{ "g", "!zf && sf == of", "!uzf && sf == of" },
		{ "s", "sf", NULL }, { "ns", "!sf", NULL }
	};
	for (size_t i = 0; i < R_ARRAY_SIZE (tests); i++) {
		if (!strcmp (cc, tests[i].cc)) {
			return !native && tests[i].micro? tests[i].micro: tests[i].expr;
		}
	}
	return cc;
}

#define IS(x) (!strcmp (name, #x))
static char *expression(const char *text, bool triad, char writes[16]) {
	char name[32], dst[96], src[96], last[96];
	int n = sscanf (text, "%31s %95[^,], %95[^,], %95[^,]", name, dst, src, last);
	if (n < 1) {
		return NULL;
	}
	char *suffix = strchr (name, '.');
	if (suffix) {
		*suffix++ = 0;
	}
	bool native = triad || (suffix && strchr (suffix, 'n'));
	if (!triad && suffix && !IS (unk_op)) {
		bool z = strchr (suffix, 'Z');
		bool c = strchr (suffix, 'C');
		if (z || c) {
			snprintf (writes, 16, "  [%s%s%s]", z? (native? "zf": "uzf"): "",
				z && c? " ": "", c? (native? "cf": "ucf"): "");
		}
	}
	if (IS (sw_complete)) {
		return strdup ("return");
	}
	if (IS (sw_next)) {
		return strdup ("continue");
	}
	if (IS (crash)) {
		return strdup ("trap()");
	}
	if (n == 2) {
		if (IS (sw_branch) || IS (jmp)) {
			return r_str_newf ("goto %s", dst);
		}
		if (IS (sw_rom)) {
			return r_str_newf ("goto rom[%s]", dst);
		}
		if (name[0] == 'j') {
			return r_str_newf ("if (%s) goto %s", condition (name + 1, native), dst);
		}
	}
	if (n < 3 || IS (unk_op)) {
		return NULL;
	}
	if (IS (jcc)) {
		return r_str_newf ("if (%s) goto %s", dst, src);
	}
	const char *a = n == 4? src: dst;
	const char *b = n == 4? last: src;
	const char *symbol = infix (name);
	if (IS (subb)) {
		return r_str_newf ("%s = %s - %s - 1", dst, a, b);
	}
	if (IS (rsub) || IS (rsbb)) {
		return r_str_newf ("%s = %s - %s%s", dst, b, a, IS (rsbb)? (native? " - cf": " - ucf"): "");
	}
	if (symbol) {
		const char *carry = IS (adc)? (native? " + cf": " + ucf"): IS (sbb)? (native? " - cf": " - ucf"): "";
		return r_str_newf ("%s = %s %s %s%s", dst, a, symbol, b, carry);
	}
	if (IS (ld) || IS (st)) {
		if (!triad) {
			return r_str_newf ("%s = %s", dst, src);
		}
		char address[200];
		snprintf (address, sizeof (address), "[%s%s%s]", src, n == 4? " + ": "", n == 4? last: "");
		return r_str_newf ("%s = %s", IS (ld)? dst: address, IS (ld)? address: dst);
	}
	if (IS (mov) || IS (mova) || IS (movxy_y) || IS (writepc) || IS (not)) {
		return r_str_newf ("%s = %s%s", IS (writepc)? "pcd": dst, IS (not)? "~": "", b);
	}
	if (IS (movxy_x)) {
		return r_str_newf ("%s = %s", dst, a);
	}
	if (r_str_startswith (name, "movxy_")) {
		return r_str_newf ("%s = %s ? %s : %s", dst, condition (name + 6, native), b, a);
	}
	if (IS (cmp) || IS (test)) {
		return r_str_newf ("flags = %s %s %s", a, IS (cmp)? "-": "&", b);
	}
	if (IS (bswap) || IS (popcnt) || IS (lzcnt)) {
		return r_str_newf ("%s = %s(%s)", dst, name, b);
	}
	if (IS (lea)) {
		return r_str_newf ("%s = %s%s%s", dst, n == 4? a: "", n == 4? " + ": "", b);
	}
	return r_str_newf ("%s = %s(%s, %s)", dst, name, a, b);
}
#undef IS

static char *pseudo(RAsmPluginSession *s, const char *text) {
	ut64 offset = s->rasm->pc;
	unsigned stride = amd_stride (s->rasm->config->cpu, &offset);
	if (!stride || R_STR_ISEMPTY (text)) {
		return NULL;
	}
	if (r_str_startswith (text, "quad[") || r_str_startswith (text, "triad[")) {
		return strdup (text);
	}
	bool triad = stride == AMD_TRIAD;
	char writes[16] = {0};
	char *expr = expression (text, triad, writes);
	r_strf_buffer (16);
	unsigned slot = offset % stride;
	char *out = r_str_newf ("%s[%" PFMT64u "].%s  %s%s", triad? "triad": "quad",
		offset / stride, slot == stride - 4? "seq": r_strf ("op[%u]", slot / 8), expr? expr: text, writes);
	free (expr);
	return out;
}

RAsmPlugin r_asm_plugin_amducode = {
	.meta = {
		.name = "amducode",
		.desc = "AMD microcode pseudo syntax with group and slot indices",
		.license = "GPL-2.0-or-later",
	},
	.parse = pseudo,
};
