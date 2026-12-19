// SPDX-License-Identifier: GPL-2.0-or-later
// Standalone QuickJS core plugin. No native plugins or npm modules required.
declare const r2: {
	cmd(command: string): string
	plugin(type: "core", factory: () => { name: string, desc: string, license: string, call(input: string): boolean }): boolean
}

function hex(n: number, width = 8): string {
	return (n >>> 0).toString(16).padStart(width, "0")
}

function parsePatch(bytes: Uint8Array) {
	const size = bytes.length
	const view = new DataView(bytes.buffer, bytes.byteOffset, size)
	const u16 = (at: number) => view.getUint16(at, true)
	const u32 = (at: number) => view.getUint32(at, true)
	if (size <= 32 || bytes[9] !== 0x80 || bytes[1] !== 0x20 || !bytes[2] || !bytes[3] || /[a-f]/.test(hex(u32(0)))) {
		throw Error("Invalid AMD microcode header")
	}
	const rev = u32(4)
	const family = rev === 0x02000008 || rev === 0xc0012102 ? 0x0f : 0x0f + bytes[7]
	const counts: Record<number, number> = {
		0x0f: 8, 0x10: 8, 0x11: 8, 0x12: 8, 0x14: 0, 0x15: 0,
		0x16: 0, 0x17: 22, 0x19: 38, 0x1a: 62
	}
	const count = counts[family]
	const triad = family <= 0x12
	const frame = family === 0x14 || family === 0x15
	const signature = family >= 0x17 ? 768 : family === 0x16 ? 576 : 0
	const body = 32 + signature
	const data = body + (signature ? 8 : 0)
	if (count === undefined || size <= data ||
		(triad && (!bytes[10] || size !== 64 + bytes[10] * 28)) ||
		(signature && (bytes[body + 1] > 1 || u32(body + 4) !== rev)) ||
		(family >= 0x19 && u16(10) && u16(10) * 16 !== size)) {
		throw Error("Inconsistent AMD patch layout")
	}
	const encrypted = frame ? !(u16(24) & 0x800) : !!signature && !!bytes[body + 1]
	const id = frame ? u16(24) & ~0x800 : u16(24)
	const cpuid = ((id & 0xff00) << 8) | 0xf00 | (id & 0xff)
	const header = {
		family: hex(family, 2), cpuid: hex(cpuid), revision: hex(rev),
		date: hex(u16(0), 4) + "-" + hex(bytes[3], 2) + "-" + hex(bytes[2], 2),
		loader: hex(u16(8), 4), size, signature, data, encrypted,
		init: frame ? undefined : bytes[triad ? 11 : body],
		checksum: triad ? hex(u32(12)) : undefined,
		required: family >= 0x19 && u32(12) ? hex(u32(12)) : undefined
	}
	const matches: { slot: number, rom: string }[] = []
	const groups: { offset: number, ops: string[], seq: string }[] = []
	if (frame && !encrypted && (size < 48 || u32(44) !== rev)) {
		throw Error("Invalid patch frame")
	}
	if (encrypted || !count) {
		return { header, matches, groups }
	}
	const start = data + 4 * count
	const stride = triad ? 28 : 36
	if (start + stride > size || (family !== 0x1a && (size - start) % stride)) {
		throw Error("Truncated microcode")
	}
	for (let slot = 0; slot < count * (triad ? 1 : 2); slot++) {
		const reg = u32(data + 4 * (triad ? slot : slot >> 1))
		const addr = triad ? reg & 0xffff : reg >>> (14 * (slot & 1))
		if (triad ? addr !== 0xffff : addr & 0x2000) {
			matches.push({ slot, rom: hex(triad ? addr : addr & 0x1fff, 4) })
		}
	}
	function word(at: number) {
		const v = u32(at)
		const shift = (at - start) / 4
		return hex(triad ? ~((v >>> shift) | (v << -shift)) : v)
	}
	for (let offset = start; offset + stride <= size; offset += stride) {
		if (!triad && !bytes.subarray(offset, offset + stride).some(Boolean)) {
			break
		}
		const ops: string[] = []
		const end = offset + stride - 4
		for (let at = offset; at < end; at += 8) {
			ops.push(word(at + 4) + word(at))
		}
		groups.push({ offset, ops, seq: word(end) })
	}
	return { header, matches, groups }
}

function readPatch() {
	const size = Number(r2.cmd("?v $s"))
	if (!Number.isInteger(size) || size <= 32 || size > 0xffff * 16) {
		throw Error("Invalid AMD patch size")
	}
	return parsePatch(new Uint8Array(JSON.parse(r2.cmd("p8j " + size + " @ 0"))))
}

// Lowercase -i registers native plugins after file detection. Re-probe only
// a recognized patch opened as raw data, leaving -n and other formats alone.
function detectLatePlugins() {
	if (!r2.cmd("Lbq~^amducode$").trim() || !r2.cmd("Laq~^amducode$").trim()) {
		return
	}
	try {
		if (JSON.parse(r2.cmd("ij")).core?.format !== "null") {
			return
		}
		readPatch()
	} catch {
		return
	}
	r2.cmd("obf")
}

detectLatePlugins()

r2.plugin("core", () => ({
	name: "amducode",
	desc: "Inspect AMD microcode patches with ucode[?j]",
	license: "GPL-2.0-or-later",
	call(input) {
		const cmd = /^ucode([j?]?)(?:\s+(\d+))?$/.exec(input)
		if (!cmd) {
			return false
		}
		if (cmd[1] === "?") {
			console.log("ucode [n]   show header, matches and first n groups (default 4)\nucodej [n]  JSON (default all groups)")
			return true
		}
		try {
			const { header, matches, groups } = readPatch()
			const json = cmd[1] === "j"
			const rows = groups.slice(0, cmd[2] ? Number(cmd[2]) : json ? groups.length : 4)
			if (json) {
				console.log(JSON.stringify({ header, matches, groups: rows }))
			} else {
				console.log("AMD family " + header.family + " CPUID " + header.cpuid + " rev " + header.revision +
					" " + header.date + " loader " + header.loader + (header.encrypted ? " encrypted" : ""))
				if (matches.length) {
					console.log("ROM " + matches.map(m => m.slot + "=0x" + m.rom).join(" "))
				}
				for (const g of rows) {
					console.log("0x" + hex(g.offset, 4) + "  " + g.ops.join(" ") + "  seq " + g.seq)
				}
			}
		} catch (e) {
			console.error(String(e))
		}
		return true
	}
}))
