// SPDX-License-Identifier: GPL-2.0-or-later
// Patch header, body layout, diagnostics and the JSON and text summaries.
// The structure follows the GhidraAmdMicrocode loader,
// https://github.com/amd-zenith/GhidraAmdMicrocode, and the amd-ucode-patch parser,
// https://github.com/amd-zenith/amd-ucode-patch.
#include <stdarg.h>
#include "amducode.h"

static void warn(AmdPatch *p, const char *fmt, ...) {
	if (p->nwarnings < AMD_MAX_WARNINGS) {
		va_list ap;
		va_start (ap, fmt);
		vsnprintf (p->warnings[p->nwarnings++], AMD_WARNING_SIZE, fmt, ap);
		va_end (ap);
	}
}

static int bcd(ut8 b) {
	return (b >> 4) * 10 + (b & 15);
}

// The build date is packed BCD, month and day in the high bytes and the year in
// the low two. Loose bounds, only to reject bytes that are not a date. One Llano
// build carries month 13.
static bool date_plausible(const ut8 *h) {
	for (int i = 0; i < 4; i++) {
		if ((h[i] & 15) > 9 || (h[i] >> 4) > 9) {
			return false;
		}
	}
	const int year = bcd (h[1]) * 100 + bcd (h[0]);
	const int day = bcd (h[2]);
	const int month = bcd (h[3]);
	if (year == 2011 && month == 13 && day == 9) {
		return true;
	}
	return month >= 1 && month <= 12 && day >= 1 && day <= 31 && year >= 1990 && year <= 2099;
}

// Jaguar carries an opaque block that is valid unless zero. The Zen block
// holds an RSA signature then its modulus, and a real patch has both.
static bool signature_valid(RBuffer *buf, ut32 family) {
	ut8 b[576];
	const int n = family == 0x16? 576: 512;
	if (r_buf_read_at (buf, AMD_HEADER, b, n) != n) {
		return false;
	}
	return family == 0x16? !r_mem_is_zero (b, 576): !r_mem_is_zero (b, 256) && !r_mem_is_zero (b + 256, 256);
}

static bool region_is_zero(RBuffer *buf, ut64 off, ut64 len) {
	ut8 tmp[512];
	while (len) {
		const int n = (int)R_MIN (len, sizeof (tmp));
		if (r_buf_read_at (buf, off, tmp, n) != n || !r_mem_is_zero (tmp, n)) {
			return false;
		}
		off += n;
		len -= n;
	}
	return true;
}

// Mirrors PatchHeader.isProbablePatch. The date, the patch level and the identity
// word must decode to a known family, and the signed families need a plausible
// signature block whose identity agrees with the patch level. The 0x80xx loader
// ID is an extra guard, since r2 probes every file it opens.
bool amd_patch_probe(RBuffer *buf, AmdPatch *p) {
	*p = (AmdPatch){0};
	const ut64 size = r_buf_size (buf);
	ut8 *h = p->header;
	if (size < AMD_HEADER || size > 0xffff * 16 || r_buf_read_at (buf, 0, h, AMD_HEADER) != AMD_HEADER) {
		return false;
	}
	if (h[9] != 0x80 || !date_plausible (h)) {
		return false;
	}
	const ut32 rev = r_read_le32 (h + 4);
	// Two K8 updates have an anomalous extended family byte.
	p->anomalous = rev == 0x02000008 || rev == 0xc0012102;
	const ut32 family = p->anomalous? 0x0f: 0x0f + h[7];
	if (family >= R_ARRAY_SIZE (amd_layouts) || !amd_layouts[family].cpu) {
		return false;
	}
	const AmdLayout *layout = &amd_layouts[family];
	ut32 id = r_read_le16 (h + 24);
	if (family == 0x14 || family == 0x15) {
		// Bit 11 is not part of the CPUID. A clear bit marks the encrypted variant.
		p->encrypted = !(id & 0x800);
		id &= ~0x800;
	}
	if (!amd_known_family (amd_id_family (id))) {
		return false;
	}
	if (layout->signature) {
		if (amd_id_family (id) != family || size < (ut64)AMD_HEADER + layout->signature ||
				!signature_valid (buf, family)) {
			return false;
		}
		p->signature_valid = true;
	}
	p->layout = layout;
	p->family = family;
	p->size = size;
	p->id = id;
	p->cpuid = ((id & 0xff00) << 8) | 0xf00 | (id & 0xff);
	p->model = amd_id_model (id);
	p->stepping = id & 0xf;
	p->uarch = amd_microarch (family, p->model);
	p->header_size = AMD_HEADER + layout->signature;
	p->data = p->header_size;
	if (layout->signature && size >= p->header_size + AMD_BODY_HEADER &&
			r_buf_read_at (buf, p->header_size, p->body, AMD_BODY_HEADER) == AMD_BODY_HEADER) {
		p->has_body_header = true;
		p->data += AMD_BODY_HEADER;
		p->encrypted = p->body[1] != 0;
		p->body_header_valid = p->body[0] <= 1 && p->body[1] <= 1;
	}
	return true;
}

static void malformed(AmdPatch *p, const char *fmt, ...) {
	char reason[AMD_WARNING_SIZE - 32];
	va_list ap;
	va_start (ap, fmt);
	vsnprintf (reason, sizeof (reason), fmt, ap);
	va_end (ap);
	// The body header is part of the raw data when the body cannot be modeled.
	p->body_kind = AMD_BODY_MALFORMED;
	p->has_body_header = false;
	p->data = p->header_size;
	p->matches = 0;
	warn (p, "Malformed patch body: %s", reason);
}

static void match_registers(RBuffer *buf, AmdPatch *p, ut32 len) {
	const ut32 need = 4 * p->layout->matches;
	if (len < need) {
		malformed (p, "not enough bytes for %d match registers: got %u, need %u", p->layout->matches, len, need);
		return;
	}
	ut8 b[4 * AMD_MAX_MATCHES];
	if (r_buf_read_at (buf, p->data, b, need) != (int)need) {
		malformed (p, "cannot read the %d match registers", p->layout->matches);
		return;
	}
	p->matches = p->layout->matches;
	for (int i = 0; i < p->matches; i++) {
		p->mr[i] = r_read_le32 (b + 4 * i);
	}
	p->code = p->data + need;
}

static void triads(RBuffer *buf, AmdPatch *p, ut32 len) {
	match_registers (buf, p, len);
	if (p->body_kind == AMD_BODY_MALFORMED) {
		return;
	}
	p->body_kind = AMD_BODY_TRIADS;
	const ut32 span = len - 4 * p->matches;
	p->groups = span / AMD_TRIAD;
	p->code_size = p->groups * AMD_TRIAD;
	p->trailing = span - p->code_size;
	p->whole = !p->trailing;
	if (span % 4 == 0) {
		p->has_checksum = true;
		for (ut32 off = 0; off < span; off += 4) {
			p->checksum += r_buf_read_le32_at (buf, p->code + off);
		}
	}
	const ut32 declared = p->header[10];
	if (p->groups != declared || !p->whole) {
		warn (p, "Body holds %u whole triads (+%u bytes); header declares %u", p->groups, p->trailing, declared);
	}
	const ut32 claimed = r_read_le32 (p->header + 12);
	if (p->has_checksum && p->checksum != claimed) {
		warn (p, "Triad checksum 0x%08x does not match the header 0x%08x", p->checksum, claimed);
	}
}

// The quad array ends at the first all-zero quad. A real quad never is zero,
// since an idle quad is filled with the NOP micro-op.
static void quads(RBuffer *buf, AmdPatch *p, ut32 len) {
	match_registers (buf, p, len);
	if (p->body_kind == AMD_BODY_MALFORMED) {
		return;
	}
	p->body_kind = AMD_BODY_QUADS;
	const ut32 span = len - 4 * p->matches;
	ut8 quad[AMD_QUAD];
	ut32 n = 0;
	while (n + AMD_QUAD <= span && r_buf_read_at (buf, p->code + n, quad, AMD_QUAD) == AMD_QUAD &&
			!r_mem_is_zero (quad, AMD_QUAD)) {
		n += AMD_QUAD;
	}
	p->code_size = n;
	p->groups = n / AMD_QUAD;
	p->trailing = span - n;
	p->whole = region_is_zero (buf, p->code + n, p->trailing);
	if (!p->whole) {
		warn (p, "Quad array is not whole quads followed by zero padding");
	}
}

// Families 0x14 and 0x15 open the body with a 16-byte frame that ends in a copy of
// the patch level. The header flag is the only encryption marker, so the frame is
// the second signal: it lies inside the encrypted region and reads back only on a
// plaintext body.
static void frame(RBuffer *buf, AmdPatch *p, ut32 len) {
	p->body_kind = p->encrypted? AMD_BODY_ENCRYPTED: AMD_BODY_FRAME;
	if (!p->encrypted && len < AMD_FRAME) {
		malformed (p, "not enough bytes for the family 0x%02x body frame: got %u, need %d", p->family, len, AMD_FRAME);
		return;
	}
	if (len >= AMD_FRAME) {
		p->frame_level = r_buf_read_le32_at (buf, p->data + 12);
		p->frame_readable = r_buf_read_le32_at (buf, p->data + 8) == 0 &&
			p->frame_level == r_read_le32 (p->header + 4);
	}
	if (p->frame_readable == p->encrypted) {
		warn (p, "Header says the body is %s, but its frame %s", p->encrypted? "encrypted": "plaintext",
			p->frame_readable? "reads back": "does not decode");
	}
}

bool amd_patch_read(RBuffer *buf, AmdPatch *p) {
	if (!amd_patch_probe (buf, p)) {
		return false;
	}
	const ut32 rev = r_read_le32 (p->header + 4);
	const ut32 len = p->size > p->data? p->size - p->data: 0;
	if (p->family == 0x14 || p->family == 0x15) {
		frame (buf, p, len);
	} else if (p->encrypted) {
		p->body_kind = AMD_BODY_ENCRYPTED;
	} else if (amd_triad_family (p->family)) {
		triads (buf, p, len);
	} else if (p->family == 0x16) {
		p->body_kind = AMD_BODY_PLAIN;
	} else {
		quads (buf, p, len);
	}
	if (p->has_body_header) {
		if (!p->body_header_valid) {
			warn (p, "Body header: unexpected flag values (init_flag=0x%02x, encrypted=0x%02x)", p->body[0], p->body[1]);
		}
		if (r_read_le32 (p->body + 4) != rev) {
			warn (p, "Body header: rev 0x%08x does not match patch level 0x%08x", r_read_le32 (p->body + 4), rev);
		}
	}
	if (p->anomalous) {
		warn (p, "Patch level 0x%08x: top byte 0x%02x is malformed; using the family 0x%02x verified for this patch",
			rev, p->header[7], p->family);
	}
	if (p->family >= 0x19) {
		const ut32 declared = r_read_le16 (p->header + 10) * 16;
		if (declared && declared != p->size) {
			warn (p, "Header declares a patch size of %u bytes, but the file holds %u", declared, p->size);
		}
	}
	return true;
}

static void hex(PJ *j, const char *key, const ut8 *b, int n) {
	char *s = r_hex_bin2strdup (b, n);
	pj_ks (j, key, s? s: "");
	free (s);
}

// Bytes of the header region the family does not model, as the Ghidra structures leave them.
static void unknown(PJ *j, const AmdPatch *p) {
	const ut8 *h = p->header;
	if (amd_triad_family (p->family)) {
		hex (j, "unknown0", h + 20, 4);
	} else if (p->family >= 0x19) {
		hex (j, "unknown0", h + 16, 8);
	} else {
		hex (j, "unknown0", h + 10, 14);
	}
	hex (j, "unknown1", h + 26, 6);
}

void amd_patch_json(PJ *j, const AmdPatch *p) {
	r_strf_buffer (40);
	const ut8 *h = p->header;
	const ut32 rev = r_read_le32 (h + 4);
	const char *name = amd_family_name (p->family);
	char *describe = amd_describe (p);
	char *fms = amd_fms (p->family, p->model, p->stepping);
	pj_ks (j, "family", r_strf ("%02x", p->family));
	pj_ks (j, "family_name", name? name: "Unknown");
	pj_ks (j, "microarch", amd_uarch_name (p->uarch));
	const char *code = amd_codename (p->family, p->model);
	if (code) {
		pj_ks (j, "codename", code);
	}
	pj_ks (j, "description", describe);
	pj_ks (j, "target", fms);
	free (describe);
	free (fms);
	pj_kn (j, "model", p->model);
	pj_kn (j, "stepping", p->stepping);
	pj_ks (j, "cpuid", r_strf ("%08x", p->cpuid));
	pj_ks (j, "id", r_strf ("%04x", p->id));
	pj_ks (j, "revision", r_strf ("%08x", rev));
	pj_ks (j, "date", r_strf ("%04x-%02x-%02x", r_read_le16 (h), h[3], h[2]));
	pj_ks (j, "loader", r_strf ("%04x", r_read_le16 (h + 8)));
	pj_kn (j, "size", p->size);
	pj_kn (j, "header_size", p->header_size);
	pj_kb (j, "signed", p->layout->signature != 0);
	pj_kn (j, "signature", p->layout->signature);
	pj_ks (j, "signature_kind", amd_signature_kind (p->family));
	if (p->layout->signature) {
		pj_kb (j, "signature_valid", p->signature_valid);
	}
	pj_ks (j, "extended_family", r_strf ("%02x", p->family - 0x0f));
	pj_kb (j, "anomalous", p->anomalous);
	const ut32 level = amd_patch_level_id (p);
	if (level != UT32_MAX) {
		pj_ks (j, "patch_cpuid", r_strf ("%04x", level));
	}
	if (amd_zen_family (p->family)) {
		pj_ko (j, "patch_fields");
		pj_kn (j, "rev", rev & 0xff);
		pj_kn (j, "stepping", rev >> 8 & 0xf);
		pj_kn (j, "model", rev >> 12 & 0xf);
		pj_kn (j, "reserved", rev >> 16 & 0xf);
		pj_kn (j, "ext_model", rev >> 20 & 0xf);
		pj_kn (j, "ext_family", rev >> 24);
		pj_end (j);
	}
	pj_ks (j, "header_data", amd_header_kind (p->family));
	unknown (j, p);
	if (amd_triad_family (p->family)) {
		pj_kn (j, "triads", h[10]);
		pj_kn (j, "init", h[11]);
		pj_ks (j, "checksum", r_strf ("%08x", r_read_le32 (h + 12)));
		pj_ks (j, "nb_dev_id", r_strf ("%08x", r_read_le32 (h + 16)));
	} else if (p->family == 0x14 || p->family == 0x15) {
		pj_kb (j, "header_encrypted", p->encrypted);
		pj_ks (j, "equivalence_id", r_strf ("%04x", p->id | (p->encrypted? 0: 0x800)));
	} else if (p->family >= 0x19) {
		pj_kn (j, "patch_size_units", r_read_le16 (h + 10));
		pj_ks (j, "required", r_strf ("%08x", r_read_le32 (h + 12)));
	}
	if (p->has_body_header) {
		pj_ko (j, "body_header");
		pj_kn (j, "init_flag", p->body[0]);
		pj_kn (j, "encrypted", p->body[1]);
		pj_ks (j, p->family == 0x1a? "loader_id": "unknown", r_strf ("%04x", r_read_le16 (p->body + 2)));
		pj_ks (j, "rev", r_strf ("%08x", r_read_le32 (p->body + 4)));
		pj_kb (j, "valid", p->body_header_valid);
		pj_end (j);
		pj_kn (j, "init", p->body[0]);
	}
	pj_ks (j, "body", amd_body_kind (p->body_kind));
	pj_kn (j, "data", p->data);
	pj_kn (j, "body_size", p->size - p->header_size);
	pj_kn (j, "body_data_size", p->size - p->data);
	pj_kb (j, "encrypted", p->encrypted);
	if ((p->family == 0x14 || p->family == 0x15) && p->body_kind != AMD_BODY_MALFORMED) {
		pj_ko (j, "frame");
		pj_ks (j, "patch_level", r_strf ("%08x", p->frame_level));
		pj_kb (j, "readable", p->frame_readable);
		pj_end (j);
	}
	pj_ka (j, "match_registers");
	for (int i = 0; i < p->matches; i++) {
		pj_s (j, r_strf ("%08x", p->mr[i]));
	}
	pj_end (j);
	pj_ka (j, "used");
	for (int i = 0; i < amd_slots (p); i++) {
		if (amd_match (p, i) >= 0) {
			pj_s (j, r_strf ("%04x", amd_match (p, i)));
		}
	}
	pj_end (j);
	pj_kn (j, "slots", amd_slots (p));
	pj_kn (j, "groups", p->groups);
	pj_kn (j, "groups_offset", p->code);
	pj_kn (j, "groups_size", p->code_size + p->trailing);
	pj_kn (j, "trailing", p->trailing);
	pj_kb (j, "whole", p->whole);
	if (p->has_checksum) {
		pj_ks (j, "group_checksum", r_strf ("%08x", p->checksum));
	}
	pj_ka (j, "warnings");
	for (int i = 0; i < p->nwarnings; i++) {
		pj_s (j, p->warnings[i]);
	}
	pj_end (j);
}

char *amd_patch_header(const AmdPatch *p) {
	const ut8 *h = p->header;
	RStrBuf *sb = r_strbuf_new ("");
	r_strbuf_appendf (sb, "AMD family %02x CPUID %08x rev %08x %04x-%02x-%02x loader %04x encrypted %s groups %u\n",
		p->family, p->cpuid, r_read_le32 (h + 4), r_read_le16 (h), h[3], h[2],
		r_read_le16 (h + 8), r_str_bool (p->encrypted), p->groups);
	char *describe = amd_describe (p);
	char *fms = amd_fms (p->family, p->model, p->stepping);
	r_strbuf_appendf (sb, "%s (%s)%s\n", describe, fms, p->layout->signature? ", signed": "");
	free (describe);
	free (fms);
	for (int i = 0; i < p->nwarnings; i++) {
		r_strbuf_appendf (sb, "warning: %s\n", p->warnings[i]);
	}
	return r_strbuf_drain (sb);
}
