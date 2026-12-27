// SPDX-License-Identifier: GPL-2.0-or-later
#include <r_anal.h>
#include "amducode.h"

typedef struct {
	const char *name;
	ut32 type;
} AmdOpcode;

#define OP(id, name, type) [id] = { #name, R_ANAL_OP_TYPE_##type }

// Field and mnemonic tables from AMDuCodePreZen.sinc (Antonio Vázquez Blanco).
static const AmdOpcode prezen_ops[512] = {
	OP (0x000, add, ADD), OP (0x001, or, OR), OP (0x002, adc, ADD), OP (0x003, sbb, SUB),
	OP (0x004, and, AND), OP (0x005, sub, SUB), OP (0x006, xor, XOR), OP (0x007, cmp, CMP),
	OP (0x008, test, ACMP), OP (0x010, rll, ROL), OP (0x011, rrl, ROR),
	OP (0x014, sll, SHL), OP (0x015, srl, SHR), OP (0x040, writepc, MOV),
	OP (0x060, mov, MOV), OP (0x070, mul, MUL), OP (0x071, imul, MUL),
	OP (0x072, muleh, MUL), OP (0x073, mulel, MUL), OP (0x07a, div1, DIV),
	OP (0x07c, div2, DIV), OP (0x07f, ld, LOAD), OP (0x150, st, STORE),
	OP (0x18d, lea, LEA), OP (0x1c0, bswap, MOV), OP (0x1f5, not, NOT), OP (0x1ff, crash, TRAP)
};

static const char *const prezen_regs[] = {
	"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
	"t1d", "t2d", "t3d", "t4d", "t5d", "t6d", "t7d", "t8d",
	"t9d", "t10d", "t11d", "t12d", "t13d", "t14d", "t15d", "t16d",
	"t17d", "t18d", "t19d", "t20d", "t21d", "t22d", "t23d", "t24d",
	"t25d", "t26d", "t27d", "t28d", "t29d", "t30d", "t31d", "t32d",
	"regmd4", "regmd5", "t35d", "regmd7", "regmd6", "t38d", "t39d", "t40d",
	"t41d", "t42d", "t43d", "t44d", "t45d", "t46d", "t47d", "t48d",
	"pcd", "t50d", "t51d", "t52d", "t53d", "t54d", "t55d", "t56d"
};

static const char *const prezen_cc[] = {
	"ccF", "ccT", "ECF", "nECF", "EZF", "nEZF", "SZnZF", "nSZnZF",
	"MSTRZ", "nMSTRZ", "STRZ", "nSTRZ", "MSTRC", "nMSTRC", "STRZnZF", "nSTRZnZF",
	"OF", "nOF", "CF", "nCF", "ZF", "nZF", "CvZF", "nCvZF",
	"SF", "nSF", "PF", "nPF", "SxOF", "nSxOF", "SxOvZF", "nSxOvZF"
};

// ZenUtils' ZenBase tables, plus the older RISC86 names where available. The
// operations after 0xb0 below are the ones only the Ghidra SLEIGH model names:
// the constant-borrow subtract (subb), reversed subtracts, and-not, the alternate
// mov encodings, mova, rol1, lzcnt and crc32c. Where both models name an
// operation (0x19 nsub or subb, 0x5c add2 or addo, 0x5e add3 or add, 0x72 sbit or
// bitrev) the ZenUtils name stays and the operation stays unmodeled.
static const AmdOpcode zen_ops[256] = {
	OP (0x18, subb, SUB), OP (0x19, nsub, SUB), OP (0x1a, subb, SUB), OP (0x1b, subb, SUB),
	OP (0x40, shl, SHL), OP (0x41, scl, SHL),
	OP (0x42, rol, ROL), OP (0x43, rol1, ROL), OP (0x44, rcl, ROL), OP (0x46, rrd, UNK),
	OP (0x47, src, UNK), OP (0x48, shr, SHR), OP (0x49, scr, SHR),
	OP (0x4a, ror, ROR), OP (0x4c, rcr, ROR), OP (0x4d, mova, MOV), OP (0x4e, sar, SAR),
	OP (0x4f, srd, UNK), OP (0x50, sub, SUB), OP (0x51, subb, SUB), OP (0x52, sbb, SUB),
	OP (0x54, rsub, SUB), OP (0x55, nadd, ADD), OP (0x56, rsbb, SUB),
	OP (0x5c, add2, ADD), OP (0x5d, adc, ADD),
	OP (0x5e, add3, ADD), OP (0x5f, add, ADD), OP (0x60, mul, MUL),
	OP (0x70, popcnt, MOV), OP (0x72, sbit, UNK), OP (0x73, lzcnt, MOV), OP (0x7b, crc32c, CRYPTO),
	OP (0x90, movxy_x, MOV), OP (0x91, movxy_y, MOV),
	OP (0x92, movxy_b, CMOV), OP (0x93, movxy_nb, CMOV),
	OP (0x94, movxy_z, CMOV), OP (0x95, movxy_nz, CMOV),
	OP (0x96, movxy_be, CMOV), OP (0x97, movxy_a, CMOV),
	OP (0x98, movxy_l, CMOV), OP (0x99, movxy_ge, CMOV),
	OP (0x9a, movxy_le, CMOV), OP (0x9b, movxy_g, CMOV),
	OP (0x9c, movxy_s, CMOV), OP (0x9e, movxy_ns, CMOV),
	OP (0xa0, mov, MOV), OP (0xa9, bswap, MOV), OP (0xb0, and, AND),
	OP (0xb1, andn, AND), OP (0xb3, andn, AND), OP (0xb5, xor, XOR),
	OP (0xb6, mov, MOV), OP (0xbe, or, OR), OP (0xc2, mov, MOV), OP (0xd0, mov, MOV),
	OP (0xff, nop, NOP)
};

static const char *const zen_regs[] = {
	"reg0", "reg1", "reg2", "reg3", "reg4", "reg5", "reg6", "reg7",
	"reg8", "reg9", "reg10", "reg11", "reg12", "reg13", "reg14", "reg15",
	"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};

#undef OP

static const char *const segments[] = {
	"vs", "cpuid", "seg2", "seg3", "seg4", "msr1", "ls", "seg7",
	"seg8", "ucode", "seg10", "seg11", "msr2", "seg13", "seg14", "seg15"
};

static const char *const zen_jumps[] = {
	NULL, "jmp", "jb", "jnb", "jz", "jnz", "jbe", "ja", "jl", "jge", "jle", "jg", "js", "jns"
};

// Pairs of predicates share the positive expression. Odd indices negate it.
typedef struct {
	RAnalCondType yes, no;
	const char *a, *b, *c;
} Predicate;

#define PRED(y,n,...) { .yes = R_ANAL_CONDTYPE_##y, .no = R_ANAL_CONDTYPE_##n, .a = __VA_ARGS__ }
static const Predicate predicates[] = {
	PRED (NV, AL, NULL), PRED (LO, HS, "ecf"), PRED (EQ, NE, "ezf"),
	PRED (LAST, LAST, "sznzf"), PRED (LAST, LAST, "mstrz"), PRED (LAST, LAST, "strz"),
	PRED (LAST, LAST, "mstrc"), PRED (LAST, LAST, "strznzf"),
	PRED (VS, VC, "of"), PRED (LO, HS, "cf"), PRED (EQ, NE, "zf"),
	PRED (LS, HI, "cf", "zf"), PRED (MI, PL, "sf"), PRED (LAST, LAST, "pf"),
	PRED (LT, GE, "sf", "of"), PRED (LE, GT, "sf", "of", "zf"),
};
#undef PRED

enum { READ_Z = 1, READ_C = 2, WRITE_Z = 4, WRITE_C = 8, NATIVE = 16 };

typedef struct {
	ut64 raw, imm;
	unsigned id, width, flags;
	const char *name, *dst, *lhs, *rhs;
	const char *segment, *base, *index;
	const Predicate *pred;
	bool inverse, triad, three, branch, external, incomplete, immediate, alu_mem;
} AmdInsn;

#define IS(x) (!strcmp (d->name, #x))

static const char *flagreg(const AmdInsn *d, const char *reg) {
	if (reg && !(d->flags & NATIVE)) {
		if (!strcmp (reg, "cf")) {
			return "ucf";
		}
		if (!strcmp (reg, "zf")) {
			return "uzf";
		}
	}
	return reg;
}

static void condition(AmdInsn *d, RAnalOp *op, unsigned cc) {
	static const ut8 zen_cc[] = { 0, 1, 18, 19, 20, 21, 22, 23, 28, 29, 30, 31, 24, 25, 25 };
	unsigned idx = d->triad? cc: zen_cc[cc];
	d->pred = &predicates[idx / 2];
	d->inverse = idx & 1;
	op->cond = d->inverse? d->pred->no: d->pred->yes;
}

static RBinSection *section_at(RArchSession *s, ut64 addr) {
	RBinBind *bin = &s->arch->binb;
	return bin->bin && bin->get_vsect_at? bin->get_vsect_at (bin->bin, addr): NULL;
}

static void branch(RArchSession *s, RAnalOp *op, AmdInsn *d, const char *name) {
	d->branch = true;
	d->name = name;
	op->eob = true;
	op->direction = R_ANAL_OP_DIR_EXEC;
	op->val = d->raw & (d->triad? 0xfff: 0x1fff);
	RBinSection *sec = section_at (s, op->addr);
	ut64 delta = op->val * AMD_TRIAD;
	if (!d->triad) {
		// Patch RAM sits at the top of the 13-bit space: 0x1fc0 on Zen 1 and 2,
		// 0x1f80 on Zen 3 and 4, 0x1e8f on Zen 5 and 6. ROM addresses are not file offsets.
		const AmdLayout *l = amd_layout (s->config->cpu);
		delta = l && l->ram_base && op->val >= (ut64)l->ram_base? (op->val - l->ram_base) * AMD_QUAD: UT64_MAX;
	}
	if (sec && delta < sec->vsize && !strcmp (sec->name, d->triad? "triads": "quads")) {
		op->jump = sec->vaddr + delta;
	} else if (d->triad && !sec && r_str_eq (s->config->cpu, "triad")) {
		op->jump = delta;
	} else {
		d->external = true;
	}
	d->imm = d->external? op->val: op->jump;
	op->type = d->external? R_ANAL_OP_TYPE_UJMP: R_ANAL_OP_TYPE_JMP;
	if (d->pred) {
		op->type |= R_ANAL_OP_TYPE_COND;
		op->fail = op->addr + op->size;
	}
}

static void sequence(RArchSession *s, RAnalOp *op, AmdInsn *d) {
	ut32 v = d->raw;
	unsigned action = d->triad? (v >> 14) & 7
		: (v & 0x20000)? 2: (v & 1)? 0: (v & 2)? 1: 3;
	d->id = action;
	op->id = (d->triad? 0x600: 0x610) | action;
	d->immediate = d->triad || (v & 0x100000);
	switch (action) {
	case 0:
		d->name = "sw_next";
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case 1:
		d->name = "sw_complete";
		op->type = R_ANAL_OP_TYPE_RET;
		op->direction = R_ANAL_OP_DIR_EXEC;
		op->eob = true;
		break;
	case 2:
		branch (s, op, d, "sw_branch");
		if (!d->triad && d->external) {
			d->name = "sw_rom";
		}
		break;
	default:
		d->name = "sw_raw";
	}
}

static void memory(RAnalOp *op, AmdInsn *d, bool load, const char *seg, const char *base, const char *index, ut32 disp) {
	d->segment = seg;
	d->base = base;
	d->index = index;
	op->direction = load? R_ANAL_OP_DIR_READ: R_ANAL_OP_DIR_WRITE;
	op->reg = base;
	op->ireg = index;
	op->scale = index? 1: 0;
	op->disp = disp;
	op->refptr = op->ptrsize = d->width;
	if (!base && !seg) {
		op->ptr = disp;
	}
}

static void prezen(RArchSession *s, RAnalOp *op, AmdInsn *d) {
	const ut64 v = d->raw;
	op->id = d->id = (v >> 54) & 511;
	d->flags = NATIVE | ((v >> 42 & 1)? WRITE_Z: 0) | ((v >> 41 & 1)? WRITE_C: 0);
	if ((d->id >> 5) == 5) {
		condition (d, op, d->id & 31);
		branch (s, op, d, "jcc");
		return;
	}
	const AmdOpcode ins = prezen_ops[d->id];
	d->name = ins.name? ins.name: "unk_op";
	op->type = ins.name? ins.type: R_ANAL_OP_TYPE_UNK;
	d->width = 1 << (v >> 30 & 3);
	d->dst = prezen_regs[v >> 46 & 63];
	d->three = v >> 52 & 1;
	d->lhs = d->three? prezen_regs[v >> 24 & 63]: d->dst;
	d->rhs = v >> 23 & 1? prezen_regs[v >> 9 & 63]: NULL;
	d->imm = (ut16)v;
	if (IS (ld) || IS (st)) {
		memory (op, d, IS (ld), NULL, d->three? d->lhs: d->rhs, d->three? d->rhs: NULL, d->rhs? 0: d->imm);
	} else if (IS (crash)) {
		op->eob = true;
		op->direction = R_ANAL_OP_DIR_EXEC;
	} else if (IS (lea)) {
		op->direction = R_ANAL_OP_DIR_REF;
	} else if (IS (imul)) {
		op->sign = true;
	}
}

// Look up the previous micro-op on demand, so random seeks and linear
// disassembly agree. A sequence word separates adjacent quads.
static bool high_half(RArchSession *s, RAnalOp *op, ut64 offset, ut64 *imm) {
	RBinSection *sec = section_at (s, op->addr);
	RBinFile *bf = s->arch->binb.bin? r_bin_cur (s->arch->binb.bin): NULL;
	unsigned back = offset % AMD_QUAD? 8: 12;
	if (offset < back || !bf || !bf->buf) {
		return false;
	}
	ut64 pos = sec? sec->paddr + op->addr - sec->vaddr: op->addr;
	ut8 b[2];
	if (pos < back || r_buf_read_at (bf->buf, pos - back, b, 2) != 2) {
		return false;
	}
	*imm |= (ut64)r_read_le16 (b) << 16;
	return true;
}

static void zen(RArchSession *s, RAnalOp *op, AmdInsn *d, ut64 offset) {
	static const ut8 widths[] = { 1, 2, 0, 4, 0, 0, 0, 8 };
	const ut64 v = d->raw;
	const unsigned mem = v >> 45 & 3;
	const unsigned id = d->id = v >> 47 & 255;
	op->id = 0x200 + (mem << 8) + id;
	d->flags = v >> 37 & 31;
	if (!mem && id && id < R_ARRAY_SIZE (zen_jumps)) {
		if (id != 1) {
			condition (d, op, id);
		}
		branch (s, op, d, zen_jumps[id]);
		return;
	}
	d->width = widths[v >> 42 & 7];
	d->dst = zen_regs[v >> 31 & 31];
	d->lhs = zen_regs[v >> 26 & 31];
	unsigned rt = v >> 21 & 31;
	d->rhs = zen_regs[rt];
	unsigned disp = (v & 0x3ff) << ((v >> 19 & 1)? 3: 0);
	if ((mem == 1 && id == 0xde) || (mem == 2 && id == 0xa0)) {
		d->name = mem == 1? "ld": "st";
		op->type = mem == 1? R_ANAL_OP_TYPE_LOAD: R_ANAL_OP_TYPE_STORE;
		memory (op, d, mem == 1, segments[v >> 10 & 15], d->lhs, rt? d->rhs: NULL, disp);
		return;
	}
	// Load-execute: rd = rs OP seg:[rt + offset]. The Ghidra model shows rs as the
	// ALU source and rt as the address base, and marks that unconfirmed. It also
	// shows the offset as stored, where ld and st scale it when bit 19 is set.
	if (mem == 1 && (id == 0x5f || id == 0x50 || id == 0x51 || id == 0xbe)) {
		d->name = zen_ops[id].name;
		op->type = zen_ops[id].type;
		d->three = true;
		d->alu_mem = true;
		memory (op, d, true, segments[v >> 10 & 15], d->rhs, NULL, v & 0x3ff);
		return;
	}
	if (mem || (id < 0x20 && !zen_ops[id].name)) {
		d->name = "uop";
		return;
	}
	AmdOpcode ins = zen_ops[id];
	if (id >= 0x20 && id < 0x30) {
		ins = (AmdOpcode){ "sub2", R_ANAL_OP_TYPE_SUB };
	} else if (id == 0x30 && (v >> 59 & 7) >= 6) {
		ins = (AmdOpcode){ "and", R_ANAL_OP_TYPE_AND };
	} else if (id >= 0x30 && id < 0x40) {
		// The low nibble only changes flags and size: one operation, rs & src2.
		ins = (AmdOpcode){ "and2", R_ANAL_OP_TYPE_AND };
	}
	d->name = ins.name? ins.name: "unk_op";
	op->type = ins.name? ins.type: R_ANAL_OP_TYPE_UNK;
	if (op->type == R_ANAL_OP_TYPE_NOP) {
		return;
	}
	if (op->type == R_ANAL_OP_TYPE_CMOV) {
		condition (d, op, id & 15);
	}
	// mov, popcnt and lzcnt read only the second source. mova copies rs and has
	// no second source at all.
	d->three = !IS (mov) && !IS (popcnt) && !IS (lzcnt) && !IS (mova);
	if (IS (mova)) {
		d->rhs = d->lhs;
		return;
	}
	if (v >> 19 & 1) {
		d->rhs = NULL;
		d->imm = (ut16)v;
		bool wide = v >> 17 & 1;
		d->incomplete = wide && !high_half (s, op, offset, &d->imm);
		if (v >> 16 & 1) {
			op->sign = true;
			d->imm = wide? (st32)d->imm: (st16)d->imm;
		}
	}
	if (IS (sar)) {
		op->sign = true;
	}
}

static char *disassemble(const RAnalOp *op, const AmdInsn *d) {
	char flags[8] = {0};
	int n = 0;
	if (!d->triad && op->size == 8) {
		for (int i = 0; i < 5; i++) {
			if (d->flags & (1 << i)) {
				flags[n++] = "zcZCn"[i];
			}
		}
	}
	if (d->branch) {
		if (d->triad && d->pred) {
			return r_str_newf ("jcc %s, 0x%" PFMT64x, prezen_cc[d->id & 31], d->external? d->imm * AMD_TRIAD: d->imm);
		}
		return r_str_newf ("%s%s%s 0x%" PFMT64x, d->name, n? ".": "", flags,
			d->triad && d->external? d->imm * AMD_TRIAD: d->imm);
	}
	if (IS (sw_raw)) {
		return r_str_newf ("sw_raw 0x%08x", (ut32)d->raw);
	}
	if (op->size == 4 || IS (nop)) {
		return strdup (d->name);
	}
	if (IS (uop)) {
		return r_str_newf ("uop 0x%016" PFMT64x, d->raw);
	}
	flags[n] = "?bw?d???q"[d->width];
	if (d->segment) {
		char addr[80], disp[24] = {0};
		if (op->disp) {
			snprintf (disp, sizeof (disp), "+0x%" PFMT64x, op->disp);
		}
		snprintf (addr, sizeof (addr), "%s:[%s%s%s%s]", d->segment, d->base,
			d->index? "+": "", d->index? d->index: "", disp);
		if (d->alu_mem) {
			return r_str_newf ("%s.%s %s, %s, %s", d->name, flags, d->dst, d->lhs, addr);
		}
		bool load = op->type == R_ANAL_OP_TYPE_LOAD;
		return r_str_newf ("%s.%s %s, %s", d->name, flags, load? d->dst: addr, load? addr: d->dst);
	}
	char imm[32], unknown[16] = {0};
	snprintf (imm, sizeof (imm), "%s0x%" PFMT64x, d->incomplete? "imm32?:": "", d->imm);
	if (IS (unk_op)) {
		snprintf (unknown, sizeof (unknown), "0x%x, ", d->id);
	}
	return r_str_newf ("%s.%s %s%s, %s%s%s", d->name, flags, unknown, d->dst,
		d->three? d->lhs: "", d->three? ", ": "", d->rhs? d->rhs: imm);
}

static bool has_model(const RAnalOp *op, const AmdInsn *d) {
	if (op->type == R_ANAL_OP_TYPE_UNK || d->incomplete) {
		return false;
	}
	if (d->branch || op->size == 4 || op->type == R_ANAL_OP_TYPE_NOP || IS (crash)) {
		return true;
	}
	// The sources name these operations but don't describe their internal steps.
	// A load-execute operation has unconfirmed operand roles, and lzcnt and crc32c
	// are named without a description.
	return d->width && !d->alu_mem && !IS (div1) && !IS (div2) && !IS (scl) && !IS (scr)
		&& !IS (nadd) && !IS (nsub) && !IS (add2) && !IS (add3) && !IS (lzcnt) && !IS (crc32c);
}

static bool carry_in(const AmdInsn *d) {
	return IS (adc) || IS (sbb) || IS (rsbb) || IS (rcl) || IS (rcr);
}

static bool compare(const AmdInsn *d) {
	return IS (cmp) || IS (test);
}

static bool merge_dst(const AmdInsn *d) {
	return d->triad && d->width < 8 && !(d->raw >> 32 & 1);
}

static void access_reg(RAnalOp *op, const char *reg, int perm) {
	if (!reg || !perm) {
		return;
	}
	RListIter *it;
	RArchValue *v;
	r_list_foreach (op->access, it, v) {
		if (r_str_eq (v->reg, reg)) {
			v->access |= perm;
			return;
		}
	}
	v = R_NEW0 (RArchValue);
	v->type = R_ANAL_VAL_REG;
	v->reg = reg;
	v->access = perm;
	r_list_append (op->access, v);
}

static RArchValue regval(const char *reg, int perm) {
	return (RArchValue){ .type = R_ANAL_VAL_REG, .reg = reg, .access = perm };
}

static int operands(const RAnalOp *op, const AmdInsn *d, RArchValue *args) {
	const RArchValue imm = { .type = R_ANAL_VAL_IMM, .imm = d->imm, .access = R_PERM_R };
	if (d->branch) {
		args[0] = imm;
		return 1;
	}
	if (op->size == 4 || op->type == R_ANAL_OP_TYPE_UNK || IS (nop) || IS (crash)) {
		return 0;
	}
	const RArchValue mem = { .type = R_ANAL_VAL_MEM, .access = R_PERM_R, .reg = d->base,
		.regdelta = d->index, .seg = d->segment, .delta = op->disp, .memref = d->width };
	if (d->alu_mem) {
		args[0] = regval (d->dst, R_PERM_W);
		args[1] = regval (d->lhs, R_PERM_R);
		args[2] = mem;
		return 3;
	}
	if (IS (ld) || IS (st)) {
		bool load = IS (ld);
		args[!load] = regval (d->dst, load? R_PERM_W: R_PERM_R);
		args[load] = mem;
		args[load].access = load? R_PERM_R: R_PERM_W;
		return 2;
	}
	int n = 0;
	if (!compare (d)) {
		args[n++] = regval (IS (writepc)? "pcd": d->dst, R_PERM_W);
	}
	if (!IS (mov) && !IS (mova) && !IS (not) && !IS (bswap) && !IS (popcnt) && !IS (lzcnt) && !IS (writepc)
			&& !IS (movxy_y) && !(IS (lea) && !d->three)) {
		args[n++] = regval (d->lhs, R_PERM_R);
	}
	if (!IS (movxy_x) && !d->incomplete) {
		args[n++] = d->rhs? regval (d->rhs, R_PERM_R): imm;
	}
	return n;
}

static void values(RAnalOp *op, const AmdInsn *d, const RArchValue *args, int n) {
	op->access = r_list_newf (free);
	for (int i = 0; i < n; i++) {
		const RArchValue *v = args + i;
		bool write = v->access & R_PERM_W;
		*RVecRArchValue_emplace_back (write? &op->dsts: &op->srcs) = *v;
		if (v->type == R_ANAL_VAL_MEM) {
			access_reg (op, v->reg, R_PERM_R);
			access_reg (op, v->regdelta, R_PERM_R);
			access_reg (op, v->seg, R_PERM_R);
		} else if (v->type == R_ANAL_VAL_REG) {
			access_reg (op, v->reg, v->access | (write && merge_dst (d)? R_PERM_R: 0));
		}
	}
	if (d->pred) {
		access_reg (op, flagreg (d, d->pred->a), R_PERM_R);
		access_reg (op, flagreg (d, d->pred->b), R_PERM_R);
		access_reg (op, flagreg (d, d->pred->c), R_PERM_R);
	}
	if (d->branch) {
		access_reg (op, d->external? "rom": "pc", R_PERM_W);
	} else if (IS (sw_complete)) {
		access_reg (op, "done", R_PERM_W);
	} else if (n && !IS (st)) {
		access_reg (op, flagreg (d, "zf"), (d->flags & READ_Z? R_PERM_R: 0) | (d->flags & WRITE_Z? R_PERM_W: 0));
		access_reg (op, flagreg (d, "cf"), ((d->flags & READ_C) || carry_in (d)? R_PERM_R: 0)
			| ((d->flags & WRITE_C) && !IS (ld)? R_PERM_W: 0));
		if (d->triad && d->flags & WRITE_Z) {
			access_reg (op, "pf", R_PERM_W);
			access_reg (op, "sf", R_PERM_W);
		}
	}
}

static void opex(RAnalOp *op, const AmdInsn *d, const RArchValue *args, int n) {
	r_strf_buffer (32);
	PJ *j = pj_new ();
	pj_o (j);
	pj_ks (j, "raw", r_strf ("0x%0*" PFMT64x, op->size * 2, d->raw));
	pj_kn (j, "operation", d->id);
	pj_kb (j, "modeled", has_model (op, d));
	if (op->size == 4) {
		if (!d->triad && (d->branch || IS (sw_complete))) {
			pj_kb (j, "immediate", d->immediate);
		}
	} else if (d->triad) {
		pj_kn (j, "class", d->raw >> 37 & 7);
		pj_kb (j, "swap", d->raw >> 53 & 1);
		pj_kb (j, "zx", d->raw >> 32 & 1);
		pj_kb (j, "pzs", d->raw >> 42 & 1);
		pj_kb (j, "cflag", d->raw >> 41 & 1);
		if (IS (ld) || IS (st)) {
			pj_kn (j, "segment", d->raw >> 33 & 15);
		}
	} else {
		pj_kn (j, "exec_unit", d->raw >> 59 & 7);
		pj_kn (j, "size_flags", d->raw >> 42 & 7);
		pj_kn (j, "flags", d->flags);
		pj_kb (j, "load", d->raw >> 45 & 1);
		pj_kb (j, "store", d->raw >> 46 & 1);
		if (!d->branch && !(d->raw >> 45 & 3)) {
			pj_kb (j, "imm32_mode", d->raw >> 17 & 1);
		}
		if (d->incomplete) {
			pj_kb (j, "missing_high_half", true);
		}
	}
	if (op->size == 8 && op->type == R_ANAL_OP_TYPE_UNK) {
		// Expose the bit fields without assigning read/write effects.
		pj_kn (j, "rd", d->triad? d->raw >> 46 & 63: d->raw >> 31 & 31);
		pj_kn (j, "rs", d->triad? d->raw >> 24 & 63: d->raw >> 26 & 31);
		pj_kn (j, "rt", d->triad? d->raw >> 9 & 63: d->raw >> 21 & 31);
		pj_kn (j, "imm16", (ut16)d->raw);
	}
	if (d->branch) {
		pj_kn (j, "microaddr", op->val);
		pj_kb (j, "external", d->external);
	}
	if (d->width) {
		pj_kn (j, "width", d->width);
	}
	pj_ka (j, "operands");
	for (int i = 0; i < n; i++) {
		const RArchValue *v = args + i;
		pj_o (j);
		pj_ks (j, "access", v->access & R_PERM_W? "w": "r");
		switch (v->type) {
		case R_ANAL_VAL_REG:
			pj_ks (j, "type", "reg");
			pj_ks (j, "value", v->reg);
			break;
		case R_ANAL_VAL_IMM:
			pj_ks (j, "type", "imm");
			pj_kn (j, "value", v->imm);
			break;
		case R_ANAL_VAL_MEM:
			pj_ks (j, "type", "mem");
			if (v->seg) {
				pj_ks (j, "segment", v->seg);
			}
			if (v->reg) {
				pj_ks (j, "base", v->reg);
			}
			if (v->regdelta) {
				pj_ks (j, "index", v->regdelta);
			}
			pj_kn (j, "disp", v->delta);
			pj_kn (j, "size", v->memref);
			break;
		}
		pj_end (j);
	}
	pj_end (j);
	pj_end (j);
	r_strbuf_set (&op->opex, pj_string (j));
	pj_free (j);
}

#include "esil_amducode.inc.c"

static bool decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	ut64 offset = op->addr;
	unsigned stride = amd_stride (s->config->cpu, &offset);
	if (!stride) {
		return false;
	}
	unsigned slot = offset % stride;
	bool seq = slot == stride - 4;
	int size = seq? 4: 8;
	if (slot % 8 || op->size < size || !op->bytes) {
		return false;
	}
	AmdInsn ins = { .triad = stride == AMD_TRIAD };
	ins.raw = amd_word (op->bytes, offset, ins.triad, seq);
	op->size = size;
	op->family = R_ANAL_OP_FAMILY_CPU;
	op->type = R_ANAL_OP_TYPE_UNK;
	// No separable opcode prefix. Branch targets occupy the low bits.
	op->nopcode = size;
	if (seq) {
		sequence (s, op, &ins);
	} else if (ins.triad) {
		prezen (s, op, &ins);
	} else {
		zen (s, op, &ins, offset);
	}
	if (ins.dst && op->type != R_ANAL_OP_TYPE_UNK
			&& op->type != R_ANAL_OP_TYPE_TRAP && op->type != R_ANAL_OP_TYPE_NOP) {
		if (!ins.rhs && !ins.incomplete && strcmp (ins.name, "movxy_x")) {
			op->val = ins.imm;
		}
		if (!op->direction && !compare (&ins)) {
			op->reg = !strcmp (ins.name, "writepc")? "pcd": ins.dst;
		}
		switch (ins.width) {
		case 2: op->datatype = R_ANAL_DATATYPE_INT16; break;
		case 4: op->datatype = R_ANAL_DATATYPE_INT32; break;
		case 8: op->datatype = R_ANAL_DATATYPE_INT64; break;
		}
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = disassemble (op, &ins);
	}
	if (mask & (R_ARCH_OP_MASK_VAL | R_ARCH_OP_MASK_OPEX)) {
		RArchValue args[3];
		int n = operands (op, &ins, args);
		// aoj requests OPEX without VAL on some r2 versions.
		values (op, &ins, args, n);
		if (mask & R_ARCH_OP_MASK_OPEX) {
			opex (op, &ins, args, n);
		}
	}
	if (mask & R_ARCH_OP_MASK_ESIL) {
		esil (op, &ins);
	}
	return true;
}

static int archinfo(RArchSession *s, ut32 query) {
	switch (query) {
	case R_ARCH_INFO_WODST:
		return 1;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 8;
	case R_ARCH_INFO_MINOP_SIZE:
	case R_ARCH_INFO_INVOP_SIZE:
	case R_ARCH_INFO_CODE_ALIGN:
		return 4;
	}
	return 0;
}

static char *regs(RArchSession *s) {
	ut64 offset = UT64_MAX;
	bool triad = amd_stride (s->config->cpu, &offset) == AMD_TRIAD;
	RStrBuf *sb = r_strbuf_new ("=PC pc\ngpr pc .64 0 0\n");
	r_strbuf_append (sb, triad? "=SP esp\n=R0 eax\n": "=SP rsp\n=R0 rax\n");
	size_t count = triad? R_ARRAY_SIZE (prezen_regs): R_ARRAY_SIZE (zen_regs);
	for (size_t i = 0; i < count; i++) {
		r_strbuf_appendf (sb, "gpr %s .64 %zu 0\n", triad? prezen_regs[i]: zen_regs[i], 8 * (i + 1));
	}
	if (!triad) {
		for (size_t i = 0; i < R_ARRAY_SIZE (segments); i++) {
			r_strbuf_appendf (sb, "gpr %s .64 %zu 0\n", segments[i], 8 * (++count));
		}
	}
	r_strbuf_appendf (sb, "gpr rom .64 %zu 0\n", 8 * (++count));
	static const char *const flags[] = {
		"zf", "cf", "sf", "of", "pf", "uzf", "ucf", "done",
		"ecf", "ezf", "sznzf", "mstrz", "strz", "mstrc", "strznzf"
	};
	for (size_t i = 0; i < R_ARRAY_SIZE (flags); i++) {
		r_strbuf_appendf (sb, "gpr %s .1 %zu 0\n", flags[i], 8 * (count + 1) + i);
	}
	return r_strbuf_drain (sb);
}

RArchPlugin r_arch_plugin_amducode = {
	.meta = {
		.name = "amducode",
		.desc = "AMD micro-ops and sequence words",
		.license = "GPL-2.0-or-later",
	},
	.arch = "amducode",
	.cpus = "quad,triad,fam0f,fam10,fam11,fam12,fam14,fam15,fam16,fam17,fam19,fam1a,encrypted",
	.bits = R_SYS_BITS_PACK1 (64),
	.endian = R_SYS_ENDIAN_LITTLE,
	.info = archinfo,
	.regs = regs,
	.decode = decode,
};
