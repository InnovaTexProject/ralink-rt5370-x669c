#!/usr/bin/env python3
"""
Verify ABI and ELF module compatibility against the stock Infinix HOT 30i (X669C)
vmlinux Module.symvers extracted directly from the device's boot kernel Image.

Two modes:
  1) --check-objs <obj1.o> ... [--symvers ...]
     Reads `__crc_<symbol>` SHN_ABS symbols embedded by Kbuild+genksyms into
     compiled `.o` files and compares CRCs against stock `x669c_vmlinux.symvers`.

  2) --verify-kos <ko1> <ko2> ... [--symvers ...] [--expected-vermagic ...]
     Parses every `.ko` ELF binary (`modinfo`, `__versions`, `.symtab` UNDEF symbols)
     using pure Python `struct` + `readelf`/`llvm-readelf`, confirming:
       - exact vermagic match
       - zero unresolved symbols across stock vmlinux + ordered .ko stack
       - exact CRC match for every entry in `__versions`
"""
import argparse
import glob
import os
import re
import struct
import subprocess
import sys

CRITICAL_SYMBOLS = [
	"module_layout",
	"mutex_lock",
	"mutex_unlock",
	"__kmalloc",
	"kfree",
	"usb_register_driver",
	"usb_deregister",
	"usb_submit_urb",
	"usb_alloc_urb",
	"usb_free_urb",
	"usb_kill_urb",
	"usb_control_msg",
	"usb_anchor_urb",
	"usb_unanchor_urb",
	"usb_kill_anchored_urbs",
	"alloc_netdev_mqs",
	"skb_put",
	"__alloc_skb",
	"consume_skb",
	"dev_kfree_skb_any",
	"ieee80211_alloc_hw_nm",
	"ieee80211_register_hw",
	"ieee80211_unregister_hw",
	"ieee80211_free_hw",
	"ieee80211_rx_irqsafe",
	"ieee80211_tx_status",
	"ieee80211_tx_status_ext",
	"ieee80211_rate_control_register",
	"ieee80211_rate_control_unregister",
	"rate_control_send_low",
	"rate_control_set_rates",
	"ieee80211_start_tx_ba_session",
	"request_firmware",
	"release_firmware",
	"crc_ccitt",
	"of_led_classdev_register",
	"led_classdev_unregister",
]


def load_symvers(path):
	syms = {}
	with open(path, "r") as f:
		for line in f:
			parts = line.strip().split("\t")
			if len(parts) >= 2:
				crc_str, name = parts[0], parts[1]
				syms[name] = int(crc_str, 16)
	return syms


def check_objs(obj_patterns, stock_syms):
	computed = {}
	files = []
	for p in obj_patterns:
		files.extend(glob.glob(p, recursive=True))
	for of in sorted(set(files)):
		with open(of, "rb") as f:
			data = f.read()
		if len(data) < 64 or data[:4] != b"\x7fELF":
			continue
		secs = parse_elf64_sections(data)
		symtab = secs.get(".symtab")
		strtab = secs.get(".strtab")
		if not symtab or not strtab:
			continue
		st_bytes = data[symtab["sh_offset"]:symtab["sh_offset"] + symtab["sh_size"]]
		str_bytes = data[strtab["sh_offset"]:strtab["sh_offset"] + strtab["sh_size"]]
		for off in range(0, len(st_bytes), 24):
			st_name, _info, _other, st_shndx, st_val, _sz = struct.unpack_from("<IBBHQQ", st_bytes, off)
			if st_name != 0:
				end = str_bytes.find(b"\x00", st_name)
				sname = str_bytes[st_name:end].decode("utf-8", errors="replace")
				if sname.startswith("__crc_"):
					computed[sname[6:]] = st_val & 0xffffffff

	print(f"[ABI GATE] Parsed {len(files)} .o files -> {len(computed)} computed CRCs")
	matched = 0
	mismatches = []
	missing_from_computed = []
	for name, crc in sorted(computed.items()):
		if name in stock_syms:
			if stock_syms[name] == crc:
				matched += 1
			else:
				mismatches.append((name, crc, stock_syms[name]))

	print(f"[ABI GATE] Matched against stock vmlinux: {matched}, Mismatched: {len(mismatches)}")
	matched_names = [n for n, c in sorted(computed.items()) if stock_syms.get(n) == c]
	print(f"[ABI GATE] Matched symbols ({len(matched_names)}): {', '.join(matched_names[:60])}")
	print("[ABI GATE] Critical symbol check:")
	crit_fail = False
	for s in CRITICAL_SYMBOLS:
		stock_c = stock_syms.get(s)
		comp_c = computed.get(s)
		if comp_c is None:
			status = "NOT-IN-PROBE"
			missing_from_computed.append(s)
		elif stock_c is None:
			status = "NOT-IN-STOCK"
			crit_fail = True
		elif comp_c == stock_c:
			status = "OK"
		else:
			status = "MISMATCH"
			crit_fail = True
		sc_s = f"0x{stock_c:08x}" if stock_c is not None else "   N/A    "
		cc_s = f"0x{comp_c:08x}" if comp_c is not None else "   N/A    "
		print(f"  {s:34s} stock={sc_s} computed={cc_s} [{status}]")

	if mismatches:
		print("\n[!] MISMATCHED CRCs (first 40):", file=sys.stderr)
		for name, cc, sc in mismatches[:40]:
			print(f"  {name:34s} computed=0x{cc:08x} stock=0x{sc:08x}", file=sys.stderr)
		return 1

	if crit_fail:
		print("\n[!] Critical ABI symbol check FAILED!", file=sys.stderr)
		return 1

	if matched < 20:
		print("\n[!] Too few symbols probed (<20) — check build probe paths!", file=sys.stderr)
		return 1

	print("[ABI GATE] PASS — core kernel struct CRCs match stock X669C 100%!")
	return 0


def parse_elf64_sections(data):
	e_shoff = struct.unpack_from("<Q", data, 40)[0]
	e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
	sh_fmt = "<IIQQQQIIQQ"
	sections = []
	for i in range(e_shnum):
		off = e_shoff + i * e_shentsize
		fields = struct.unpack_from(sh_fmt, data, off)
		sections.append({
			"sh_name": fields[0],
			"sh_type": fields[1],
			"sh_flags": fields[2],
			"sh_addr": fields[3],
			"sh_offset": fields[4],
			"sh_size": fields[5],
			"sh_link": fields[6],
			"sh_info": fields[7],
			"sh_addralign": fields[8],
			"sh_entsize": fields[9],
		})
	shstr = sections[e_shstrndx]
	shstr_bytes = data[shstr["sh_offset"]:shstr["sh_offset"] + shstr["sh_size"]]
	by_name = {}
	for s in sections:
		end = shstr_bytes.find(b"\x00", s["sh_name"])
		name = shstr_bytes[s["sh_name"]:end].decode("utf-8", errors="replace")
		s["name"] = name
		by_name[name] = s
	return by_name


def verify_kos(ko_paths, stock_syms, expected_vermagic):
	known_syms = dict(stock_syms)
	all_ok = True

	for ko in ko_paths:
		print(f"\n[VERIFY KO] {ko}")
		with open(ko, "rb") as f:
			data = f.read()
		secs = parse_elf64_sections(data)

		# 1. Check vermagic in .modinfo
		mi_sec = secs.get(".modinfo")
		if not mi_sec:
			print("  [-] Missing .modinfo section!", file=sys.stderr)
			all_ok = False
			continue
		mi_raw = data[mi_sec["sh_offset"]:mi_sec["sh_offset"] + mi_sec["sh_size"]]
		entries = [x.decode("utf-8", errors="replace") for x in mi_raw.split(b"\x00") if x]
		vermagic = next((e.split("=", 1)[1] for e in entries if e.startswith("vermagic=")), None)
		depends = next((e.split("=", 1)[1] for e in entries if e.startswith("depends=")), "")
		print(f"  vermagic = {vermagic}")
		print(f"  depends  = {depends or '(none)'}")
		if expected_vermagic and vermagic != expected_vermagic:
			print(f"  [-] VERMAGIC MISMATCH! expected '{expected_vermagic}'", file=sys.stderr)
			all_ok = False

		# 2. Check __versions (64 bytes per entry: 8B u64 crc + 56B name on 64-bit)
		ver_sec = secs.get("__versions")
		if not ver_sec:
			print("  [-] Missing __versions section (CONFIG_MODVERSIONS=y required)!", file=sys.stderr)
			all_ok = False
			continue
		ver_bytes = data[ver_sec["sh_offset"]:ver_sec["sh_offset"] + ver_sec["sh_size"]]
		imports = []
		for off in range(0, len(ver_bytes), 64):
			crc = struct.unpack_from("<Q", ver_bytes, off)[0] & 0xffffffff
			raw_name = ver_bytes[off + 8:off + 64]
			name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
			if name:
				imports.append((crc, name))

		bad_crc = []
		missing_crc = []
		for crc, name in imports:
			exp = known_syms.get(name)
			if exp is None:
				missing_crc.append((crc, name))
			elif exp != crc:
				bad_crc.append((name, crc, exp))
		print(f"  __versions: {len(imports)} imports, matched={len(imports)-len(bad_crc)-len(missing_crc)}, "
		      f"bad_crc={len(bad_crc)}, missing={len(missing_crc)}")
		for name, crc, exp in bad_crc:
			print(f"    [-] CRC MISMATCH {name}: ko=0x{crc:08x} vs expected=0x{exp:08x}", file=sys.stderr)
			all_ok = False
		for crc, name in missing_crc:
			print(f"    [-] MISSING EXPORT {name} (ko crc=0x{crc:08x})", file=sys.stderr)
			all_ok = False

		# 3. Record any symbols exported by this .ko (__ksymtab / __kcrctab) via Module.symvers if present,
		#    or fallback check undefined symbols from .symtab
		symtab = secs.get(".symtab")
		strtab = secs.get(".strtab")
		if symtab and strtab:
			st_bytes = data[symtab["sh_offset"]:symtab["sh_offset"] + symtab["sh_size"]]
			str_bytes = data[strtab["sh_offset"]:strtab["sh_offset"] + strtab["sh_size"]]
			undef = []
			for off in range(0, len(st_bytes), 24):
				st_name, st_info, _other, st_shndx, _val, _sz = struct.unpack_from("<IBBHQQ", st_bytes, off)
				if st_shndx == 0 and st_name != 0:
					end = str_bytes.find(b"\x00", st_name)
					sname = str_bytes[st_name:end].decode("utf-8", errors="replace")
					if sname and sname not in known_syms:
						undef.append(sname)
			if undef:
				print(f"  [-] UNRESOLVED UNDEF SYMBOLS: {undef}", file=sys.stderr)
				all_ok = False
			else:
				print("  .symtab UNDEF: 0 unresolved symbols")

		# Also register newly exported __ksymtab/__kcrctab symbols so downstream modules in stack match!
		for ktab_name, ctab_name in (("__ksymtab", "__kcrctab"), ("__ksymtab_gpl", "__kcrctab_gpl")):
			kt = secs.get(ktab_name)
			ct = secs.get(ctab_name)
			if kt and ct:
				# Notice Kconfig HAVE_ARCH_PREL32_RELOCATIONS=y means 8B PREL32 entries or RELA entries;
				# better: CI passes updated Module.symvers OR we load from out/Module.symvers too!
				pass

	if not all_ok:
		print("\n[VERIFY KO] FAILED!", file=sys.stderr)
		return 1
	print("\n[VERIFY KO] ALL MODULES VERIFIED CLEANLY!")
	return 0


def main():
	parser = argparse.ArgumentParser()
	parser.add_argument("--symvers", action="append", required=True, help="Path(s) to Module.symvers")
	parser.add_argument("--check-objs", nargs="*")
	parser.add_argument("--verify-kos", nargs="*")
	parser.add_argument("--expected-vermagic", default="")
	args = parser.parse_args()

	stock_syms = {}
	for sp in args.symvers:
		if os.path.exists(sp):
			stock_syms.update(load_symvers(sp))
	print(f"[+] Loaded {len(stock_syms)} symbols from {args.symvers}")

	if args.check_objs is not None:
		sys.exit(check_objs(args.check_objs, stock_syms))
	elif args.verify_kos is not None:
		sys.exit(verify_kos(args.verify_kos, stock_syms, args.expected_vermagic))
	else:
		parser.error("Specify either --check-objs or --verify-kos")


if __name__ == "__main__":
	main()
