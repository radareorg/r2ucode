// SPDX-License-Identifier: GPL-2.0-or-later
#include <r_arch.h>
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
	OP (0x18d, lea, LEA), OP (0x1c0, bswap, UNK), OP (0x1f5, not, NOT), OP (0x1ff, crash, TRAP)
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

// Zen RegOp fields and opcode numbers follow the RISC86 reference (see README).
static const AmdOpcode zen_ops[256] = {
	OP (0x19, nsub, SUB), OP (0x30, and, AND), OP (0x40, shl, SHL),
	OP (0x41, bll, UNK), OP (0x42, rol, ROL), OP (0x44, rlc, ROL),
	OP (0x46, rrd, UNK), OP (0x47, src, UNK), OP (0x48, shr, SHR),
	OP (0x4a, ror, ROR), OP (0x4c, rrc, ROR), OP (0x4f, srd, UNK),
	OP (0x50, sub, SUB), OP (0x52, sbb, SUB), OP (0x55, nadd, ADD),
	OP (0x5c, add2, ADD), OP (0x5d, adc, ADD), OP (0x5e, add3, ADD),
	OP (0x5f, add, ADD), OP (0x70, popcnt, UNK), OP (0x72, sbit, UNK),
	OP (0x93, mov2, MOV), OP (0xa0, mov, MOV), OP (0xa9, bswap, UNK),
	OP (0xb5, xor, XOR), OP (0xbe, or, OR)
};

static const char *const zen_regs[] = {
	"reg0", "reg1", "reg2", "reg3", "reg4", "reg5", "reg6", "reg7",
	"reg8", "reg9", "reg10", "reg11", "reg12", "reg13", "reg14", "reg15",
	"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};

#undef OP

// Each pre-Zen dword is rotated by its word index in the triad array.
static ut32 triad_word(const ut8 *bytes, unsigned index) {
	ut32 v = ~r_read_le32 (bytes);
	return (v >> (index & 31)) | (v << ((-index) & 31));
}

static ut64 triad_target(RArchSession *s, RAnalOp *op) {
	ut32 target = (op->val & 0xfff) * AMD_TRIAD;
	// Local triad 0 starts after the header and matches. ROM targets are external.
	RBinBind *bin = &s->arch->binb;
	if (bin->bin && bin->get_vsect_at) {
		RBinSection *sec = bin->get_vsect_at (bin->bin, op->addr);
		if (sec && target < sec->vsize && !strcmp (sec->name, "triads")) {
			return sec->vaddr + target;
		}
	}
	return target;
}

static void prezen(RArchSession *s, RAnalOp *op, bool disasm) {
	const ut64 v = op->val;
	if (op->size == 4) {
		switch ((v >> 14) & 7) {
		case 0:
			op->type = R_ANAL_OP_TYPE_NOP;
			if (disasm) {
				op->mnemonic = strdup ("sw_next");
			}
			break;
		case 1:
			op->type = R_ANAL_OP_TYPE_RET;
			op->eob = true;
			if (disasm) {
				op->mnemonic = strdup ("sw_complete");
			}
			break;
		case 2:
			op->type = R_ANAL_OP_TYPE_JMP;
			op->jump = triad_target (s, op);
			op->eob = true;
			if (disasm) {
				op->mnemonic = r_str_newf ("sw_branch 0x%" PFMT64x, op->jump);
			}
			break;
		default:
			if (disasm) {
				op->mnemonic = r_str_newf ("sw_raw 0x%08x", (ut32)v);
			}
		}
		return;
	}
	const unsigned id = (v >> 54) & 0x1ff;
	if ((id >> 5) == 5) {
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = triad_target (s, op);
		op->fail = op->addr + op->size;
		op->eob = true;
		if (disasm) {
			op->mnemonic = r_str_newf ("jcc %s, 0x%" PFMT64x, prezen_cc[id & 31], op->jump);
		}
		return;
	}
	const AmdOpcode *ins = &prezen_ops[id];
	if (ins->name) {
		op->type = ins->type;
	}
	if (disasm) {
		char imm[16], unknown[16];
		snprintf (imm, sizeof (imm), "0x%x", (ut16)v);
		snprintf (unknown, sizeof (unknown), "0x%x, ", id);
		const char *dst = prezen_regs[(v >> 46) & 63];
		const char *src1 = prezen_regs[(v >> 24) & 63];
		const char *src2 = (v >> 23) & 1? prezen_regs[(v >> 9) & 63]: imm;
		bool three = (v >> 52) & 1;
		op->mnemonic = r_str_newf ("%s.%c %s%s, %s%s%s", ins->name? ins->name: "unk_op",
			"bwdq"[(v >> 30) & 3], ins->name? "": unknown, dst, three? src1: "", three? ", ": "", src2);
	}
}

static void zen_sequence(RAnalOp *op, bool disasm) {
	ut32 v = op->val;
	unsigned action = (v >> 16) & 15;
	unsigned target = v & 0x1fff;
	if (!action && target == 1) {
		op->type = R_ANAL_OP_TYPE_NOP;
		if (disasm) {
			op->mnemonic = strdup ("sw_next");
		}
	} else if (action == 2) {
		// Targets are in microcode ROM, outside the file's address space.
		op->type = R_ANAL_OP_TYPE_UJMP;
		op->eob = true;
		if (disasm) {
			op->mnemonic = r_str_newf ("sw_rom 0x%x", target);
		}
	} else if (disasm) {
		op->mnemonic = action? r_str_newf ("sw_raw 0x%08x", v): r_str_newf ("sw_rel 0x%x", target);
	}
}

static void zen(RAnalOp *op, bool disasm) {
	static const char *const segments[] = {
		"vs", "1", "2", "3", "4", "ms", "ls", "7", "8", "ps", "10", "11", "12", "13", "14", "15"
	};
	if (op->size == 4) {
		zen_sequence (op, disasm);
		return;
	}
	const ut64 v = op->val;
	const unsigned cls = (v >> 59) & 7;
	const unsigned id = (v >> 47) & 255;
	const char size = "bwdq"[(v >> 42) & 3];
	const char *dst = zen_regs[(v >> 31) & 31];
	const char *src = zen_regs[(v >> 26) & 31];
	const char *reg = zen_regs[(v >> 21) & 31];
	if (v == 0x007f9c0000000000ULL) {
		op->type = R_ANAL_OP_TYPE_NOP;
		if (disasm) {
			op->mnemonic = strdup ("nop");
		}
	} else if (cls == 6 || cls == 7) {
		const AmdOpcode *ins = &zen_ops[id];
		if (ins->name) {
			op->type = ins->type;
		}
		if (disasm) {
			char imm[16], unknown[16];
			snprintf (imm, sizeof (imm), "0x%x", (ut16)v);
			snprintf (unknown, sizeof (unknown), "0x%x, ", id);
			op->mnemonic = r_str_newf ("%s.%c%s%s %s%s, %s, %s", ins->name? ins->name: "unk_op",
				size, (v >> 41) & 1? "s": "", cls == 6? "x": "", ins->name? "": unknown,
				dst, src, (v >> 19) & 1? imm: reg);
		}
	} else if ((cls == 2 || cls == 4 || cls == 5) && !((v >> 55) & 15)) {
		bool load = (v >> 45) & 1;
		op->type = load? R_ANAL_OP_TYPE_LOAD: R_ANAL_OP_TYPE_STORE;
		if (disasm) {
			char addr[64], disp[16] = {0};
			if (v & 0x3ff) {
				snprintf (disp, sizeof (disp), "+0x%x", (unsigned)v & 0x3ff);
			}
			bool index = !((v >> 37) & 1);
			snprintf (addr, sizeof (addr), "%s:[%s%s%s%s]", segments[(v >> 10) & 15],
				src, index? "+": "", index? reg: "", disp);
			op->mnemonic = r_str_newf ("%s.%c%s %s, %s", load? "ld": "st", size, cls == 4? "p": "",
				load? dst: addr, load? addr: dst);
		}
	} else if (cls == 1 && id == 5) {
		op->type = R_ANAL_OP_TYPE_UJMP;
		op->eob = true;
		if (disasm) {
			op->mnemonic = r_str_newf ("jmp 0x%x", (ut16)v);
		}
	} else if (disasm) {
		op->mnemonic = r_str_newf ("uop 0x%016" PFMT64x, v);
	}
}

static bool decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	ut64 offset = op->addr;
	unsigned stride = amd_stride (s->config->cpu, &offset);
	if (!stride) {
		return false;
	}
	bool triad = stride == AMD_TRIAD;
	unsigned slot = offset % stride;
	bool seq = slot == stride - 4;
	int size = seq? 4: 8;
	if (slot % 8 || op->size < size) {
		return false;
	}
	const ut8 *b = op->bytes;
	const bool disasm = mask & R_ARCH_OP_MASK_DISASM;
	op->size = size;
	op->type = R_ANAL_OP_TYPE_UNK;
	if (triad) {
		unsigned index = offset / 4;
		op->val = triad_word (b, index);
		if (!seq) {
			op->val |= (ut64)triad_word (b + 4, index + 1) << 32;
		}
		prezen (s, op, disasm);
	} else {
		op->val = seq? r_read_le32 (b): r_read_le64 (b);
		zen (op, disasm);
	}
	return true;
}

static int archinfo(RArchSession *s, ut32 query) {
	switch (query) {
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

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_amducode,
	.version = R2_VERSION
};
#endif
