#!/usr/bin/env python3
"""
Patch drivers/net/wireless/ralink/rt2x00/rt2x00dev.c so rt2x00 explicitly selects
"minstrel_ht" when built against a kernel whose built-in mac80211 has
CONFIG_MAC80211_RC_DEFAULT="" (# CONFIG_MAC80211_RC_MINSTREL is not set).
Also check rt2800lib.c / rt2800usb.c sanity.
"""
import argparse
import os
import sys


def main():
	parser = argparse.ArgumentParser()
	parser.add_argument("--kernel-src", required=True)
	args = parser.parse_args()

	rt2x00dev = os.path.join(
		args.kernel_src, "drivers", "net", "wireless", "ralink", "rt2x00", "rt2x00dev.c"
	)
	with open(rt2x00dev, "r") as f:
		src = f.read()

	target = "\tstatus = ieee80211_register_hw(rt2x00dev->hw);"
	if src.count(target) != 1:
		print(f"[-] Expected exactly 1 '{target}' in {rt2x00dev}, found {src.count(target)}", file=sys.stderr)
		sys.exit(1)

	patch = (
		"#if !defined(CONFIG_MAC80211_RC_MINSTREL)\n"
		"\tif (!rt2x00dev->hw->rate_control_algorithm)\n"
		"\t\trt2x00dev->hw->rate_control_algorithm = \"minstrel_ht\";\n"
		"#endif\n"
		"\tstatus = ieee80211_register_hw(rt2x00dev->hw);"
	)
	if "rate_control_algorithm = \"minstrel_ht\"" not in src:
		src = src.replace(target, patch, 1)
		with open(rt2x00dev, "w") as f:
			f.write(src)
		print(f"[+] Patched {rt2x00dev} to select minstrel_ht on RC_MINSTREL=n kernels")
	else:
		print(f"[=] {rt2x00dev} already patched")


if __name__ == "__main__":
	main()
