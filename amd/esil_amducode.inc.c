// SPDX-License-Identifier: GPL-2.0-or-later
// Included by arch_amducode.c. Keep the condition and flag banks shared
// with operand analysis. The stack holds the result until flags are written.
static void predicate_expr(RStrBuf *sb, const AmdInsn *d) {
	const Predicate *p = d->pred;
	r_strbuf_append (sb, p->a? flagreg (d, p->a): "0");
	if (p->b) {
		r_strbuf_appendf (sb, ",%s,%s", flagreg (d, p->b), p->yes == R_ANAL_CONDTYPE_LS? "|": "^");
	}
	if (p->c) {
		r_strbuf_appendf (sb, ",%s,|", flagreg (d, p->c));
	}
	if (d->inverse) {
		r_strbuf_append (sb, ",!");
	}
}

static void memory_expr(RAnalOp *op, const AmdInsn *d) {
	RStrBuf *sb = &op->esil;
	bool store = IS (st);
	if (store) {
		r_strbuf_appendf (sb, "%s,", d->dst);
	}
	r_strbuf_appendf (sb, "0x%" PFMT64x, op->disp);
	if (d->base) {
		r_strbuf_appendf (sb, ",%s,+", d->base);
	}
	if (d->index) {
		r_strbuf_appendf (sb, ",%s,+", d->index);
	}
	if (d->segment) {
		r_strbuf_appendf (sb, ",%s,+", d->segment);
	}
	r_strbuf_appendf (sb, ",%s[%u]", store? "=": "", d->width);
}

static void shift_expr(RAnalOp *op, const AmdInsn *d, const char *b, ut64 mask) {
	RStrBuf *sb = &op->esil;
	const unsigned bits = d->width * 8;
	const bool left = IS (shl) || IS (sll) || op->type == R_ANAL_OP_TYPE_ROL;
	const bool rotate = op->type == R_ANAL_OP_TYPE_ROL || op->type == R_ANAL_OP_TYPE_ROR;
	const bool through = carry_in (d);
	const char *cf = flagreg (d, "cf");
	char count[64], a[48];
	snprintf (a, sizeof (a), "0x%" PFMT64x ",%s,&", mask, d->lhs);
	if (through) {
		snprintf (count, sizeof (count), "%u,%u,%s,&,%%", bits + 1, bits == 64? 63: 31, b);
	} else {
		snprintf (count, sizeof (count), "%u,%s,&", bits - 1, b);
	}
	r_strbuf_appendf (sb, "%s,?{,", count);
	if (IS (sar)) {
		r_strbuf_appendf (sb, "%s,%u,%s,~,ASR", count, bits, a);
	} else {
		r_strbuf_appendf (sb, "%s,%s,%s", count, a, left? "<<": ">>");
	}
	if (rotate) {
		r_strbuf_appendf (sb, ",%s,%u,-,%s", count, bits, a);
		if (through) {
			r_strbuf_appendf (sb, ",1,SWAP,%s", left? ">>": "<<");
		}
		r_strbuf_appendf (sb, ",%s,|", left? ">>": "<<");
		if (through) {
			if (left) {
				r_strbuf_appendf (sb, ",1,%s,-,%s,<<,|", count, cf);
			} else {
				r_strbuf_appendf (sb, ",%s,%u,-,%s,<<,|", count, bits, cf);
			}
		}
	}
	if (d->flags & WRITE_C) {
		if (left) {
			r_strbuf_appendf (sb, ",%s,%u,-", count, bits);
		} else {
			r_strbuf_appendf (sb, ",1,%s,-", count);
		}
		r_strbuf_appendf (sb, ",%s,>>,1,&,%s,:=", a, cf);
	}
	r_strbuf_appendf (sb, ",}{,%s,}", a);
}

static void alu_expr(RAnalOp *op, const AmdInsn *d, const char *b, ut64 mask) {
	RStrBuf *sb = &op->esil;
	const char *a = d->lhs;
	const char *cf = flagreg (d, "cf");
	const unsigned bits = d->width * 8;
	if (IS (rsub) || IS (rsbb)) {
		// Reversed subtract: the second source minus rs.
		const char *t = a;
		a = b;
		b = t;
	}
	switch (op->type) {
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_CMP: {
		const bool add = op->type == R_ANAL_OP_TYPE_ADD;
		const char *symbol = add? "+": "-";
		r_strbuf_appendf (sb, "%s,%s,%s", b, a, symbol);
		if (carry_in (d)) {
			r_strbuf_appendf (sb, ",%s,SWAP,%s", cf, symbol);
		} else if (IS (subb)) {
			// A constant borrow: a - b - 1.
			r_strbuf_append (sb, ",1,SWAP,-");
		}
		if (d->flags & WRITE_C) {
			// Carry/borrow from the sign bits of both inputs and the final
			// result. This also handles a carry-in when b is all ones.
			if (add) {
				r_strbuf_appendf (sb, ",DUP,0x%" PFMT64x ",^,%s,%s,|,&,%s,%s,&,|", mask, a, b, a, b);
			} else {
				r_strbuf_appendf (sb, ",DUP,%s,0x%" PFMT64x ",^,%s,|,&,%s,0x%" PFMT64x ",^,%s,&,|", a, mask, b, a, mask, b);
			}
			r_strbuf_appendf (sb, ",%u,SWAP,>>,1,&,%s,:=", bits - 1, cf);
		}
		return;
	}
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_SAR:
	case R_ANAL_OP_TYPE_ROL:
	case R_ANAL_OP_TYPE_ROR: {
		// rol1 rotates left by the second source plus one.
		char count[96];
		if (IS (rol1)) {
			snprintf (count, sizeof (count), "1,%s,+", b);
			b = count;
		}
		shift_expr (op, d, b, mask);
		return;
	}
	case R_ANAL_OP_TYPE_MUL:
		if (IS (muleh) && bits == 64) {
			r_strbuf_appendf (sb, "%s,%s,L*,POP", b, a);
		} else if (IS (muleh)) {
			r_strbuf_appendf (sb, "%u,0x%" PFMT64x ",%s,&,0x%" PFMT64x ",%s,&,*,>>", bits, mask, b, mask, a);
		} else {
			r_strbuf_appendf (sb, "%s,%s,*", b, a);
		}
		break;
	case R_ANAL_OP_TYPE_CMOV:
		predicate_expr (sb, d);
		r_strbuf_appendf (sb, ",?{,%s,}{,%s,}", b, a);
		break;
	case R_ANAL_OP_TYPE_MOV:
		if (IS (bswap)) {
			for (unsigned i = 0; i < d->width; i++) {
				r_strbuf_appendf (sb, "%s%u,%u,%s,>>,255,&,<<%s", i? ",": "",
					bits - 8 - i * 8, i * 8, b, i? ",|": "");
			}
		} else if (IS (popcnt)) {
			r_strbuf_appendf (sb, "0x%" PFMT64x ",%s,&,POPCNT", mask, b);
		} else {
			r_strbuf_append (sb, IS (movxy_x)? a: b);
		}
		break;
	case R_ANAL_OP_TYPE_NOT:
		r_strbuf_appendf (sb, "0x%" PFMT64x ",%s,^", mask, b);
		break;
	case R_ANAL_OP_TYPE_LEA:
		if (d->three) {
			r_strbuf_appendf (sb, "%s,%s,+", b, a);
		} else {
			r_strbuf_append (sb, b);
		}
		break;
	default:
		if (IS (andn)) {
			// 0xb1 is rs & ~src2, 0xb3 is ~rs & src2.
			const bool swapped = d->id == 0xb3;
			r_strbuf_appendf (sb, "%s,0x%" PFMT64x ",%s,^,&", swapped? b: a, mask, swapped? a: b);
		} else {
			r_strbuf_appendf (sb, "%s,%s,%s", b, a, IS (or)? "|": IS (xor)? "^": "&");
		}
		break;
	}
	if (d->flags & WRITE_C) {
		r_strbuf_appendf (sb, ",0,%s,:=", cf);
	}
}

static void esil(RAnalOp *op, const AmdInsn *d) {
	RStrBuf *sb = &op->esil;
	if (!has_model (op, d)) {
		r_strbuf_setf (sb, "%d,%d,TRAP", op->id, R_ANAL_TRAP_UNHANDLED);
		return;
	}
	if (d->branch) {
		if (d->pred) {
			predicate_expr (sb, d);
			r_strbuf_append (sb, ",?{,");
		}
		r_strbuf_appendf (sb, "0x%" PFMT64x ",%s,=%s%s", d->imm, d->external? "rom": "pc",
			d->external? ",BREAK": "", d->pred? ",}": "");
		return;
	}
	switch (op->type) {
	case R_ANAL_OP_TYPE_NOP:
		r_strbuf_set (sb, ",");
		return;
	case R_ANAL_OP_TYPE_RET:
		r_strbuf_set (sb, "1,done,=,BREAK");
		return;
	case R_ANAL_OP_TYPE_TRAP:
		r_strbuf_setf (sb, "0,%d,TRAP", R_ANAL_TRAP_HALT);
		return;
	case R_ANAL_OP_TYPE_STORE:
		memory_expr (op, d);
		return;
	}
	const unsigned bits = d->width * 8;
	const ut64 mask = UT64_MAX >> (64 - bits);
	if (IS (ld)) {
		memory_expr (op, d);
	} else {
		r_strf_buffer (32);
		alu_expr (op, d, d->rhs? d->rhs: r_strf ("0x%" PFMT64x, d->imm), mask);
	}
	if (bits < 64) {
		r_strbuf_appendf (sb, ",0x%" PFMT64x ",&", mask);
	}
	if (d->flags & WRITE_Z) {
		r_strbuf_appendf (sb, ",DUP,!,%s,:=", flagreg (d, "zf"));
		if (d->triad) {
			r_strbuf_appendf (sb, ",DUP,%u,SWAP,>>,sf,:=,DUP,255,&,POPCNT,1,&,!,pf,:=", bits - 1);
		}
	}
	if (compare (d)) {
		r_strbuf_append (sb, ",POP");
	} else {
		const char *dst = IS (writepc)? "pcd": d->dst;
		if (merge_dst (d)) {
			r_strbuf_appendf (sb, ",0x%" PFMT64x ",%s,&,|", ~mask, dst);
		}
		r_strbuf_appendf (sb, ",%s,=", dst);
	}
}
