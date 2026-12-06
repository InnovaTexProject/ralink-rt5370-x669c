#!/usr/bin/env python3
"""
Copy upstream mac80211 rc80211_minstrel sources into a standalone out-of-tree
kernel module directory (`out_rc_minstrel/`) using ONLY public exported mac80211
APIs verified against stock X669C vmlinux Module.symvers.
"""
import argparse
import os
import re
import shutil


RC_COMPAT_H = r"""#ifndef _RC_MINSTREL_OOT_COMPAT_H
#define _RC_MINSTREL_OOT_COMPAT_H

#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/types.h>
#include <linux/ieee80211.h>
#include <net/cfg80211.h>
#include <net/mac80211.h>

static inline int
ieee80211_chandef_get_shift(struct cfg80211_chan_def *chandef)
{
	switch (chandef->width) {
	case NL80211_CHAN_WIDTH_5:
		return 2;
	case NL80211_CHAN_WIDTH_10:
		return 1;
	default:
		return 0;
	}
}

static inline int
ieee80211_frame_duration(enum nl80211_band band, size_t len,
			 int rate, int erp, int short_preamble,
			 int shift)
{
	int dur;

	if (band == NL80211_BAND_5GHZ || erp) {
		dur = 16 + 16 + 4;
		dur *= 1 << shift;
		dur += 4 * DIV_ROUND_UP((16 + 8 * (len + 4) + 6) * 10,
					4 * rate);
	} else {
		dur = 10;
		dur += short_preamble ? (72 + 24) : (144 + 48);
		dur += DIV_ROUND_UP(8 * (len + 4) * 10, rate);
	}

	return dur;
}

int __init rc80211_minstrel_init(void);
void rc80211_minstrel_exit(void);
int __init rc80211_minstrel_ht_init(void);
void rc80211_minstrel_ht_exit(void);

#endif /* _RC_MINSTREL_OOT_COMPAT_H */
"""

MINSTREL_MOD_MAIN_C = r"""#include <linux/module.h>
#include <linux/init.h>
#include "rc_compat.h"

static int __init innovatex_minstrel_init(void)
{
	int ret;

	ret = rc80211_minstrel_init();
	if (ret)
		return ret;

	ret = rc80211_minstrel_ht_init();
	if (ret) {
		rc80211_minstrel_exit();
		return ret;
	}

	pr_info("rc80211_minstrel: registered minstrel & minstrel_ht for X669C\n");
	return 0;
}

static void __exit innovatex_minstrel_exit(void)
{
	rc80211_minstrel_ht_exit();
	rc80211_minstrel_exit();
	pr_info("rc80211_minstrel: unregistered rate control\n");
}

module_init(innovatex_minstrel_init);
module_exit(innovatex_minstrel_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Felix Fietkau / Fariz (@InnovaTex) OOT Backport");
MODULE_DESCRIPTION("Standalone mac80211 Minstrel & Minstrel-HT rate control for X669C");
"""

KBUILD_TEXT = r"""ccflags-y += -D__CHECK_ENDIAN__
obj-m := rc80211_minstrel.o
rc80211_minstrel-y := rc80211_minstrel_core.o rc80211_minstrel_ht.o minstrel_mod_main.o
"""


def main():
	parser = argparse.ArgumentParser()
	parser.add_argument("--kernel-src", required=True)
	parser.add_argument("--out-dir", required=True)
	args = parser.parse_args()

	mac_dir = os.path.join(args.kernel_src, "net", "mac80211")
	os.makedirs(args.out_dir, exist_ok=True)

	for fname in ("rc80211_minstrel.h", "rc80211_minstrel_ht.h"):
		shutil.copy2(os.path.join(mac_dir, fname), os.path.join(args.out_dir, fname))

	# Add ba_requested bitmask to struct minstrel_ht_sta so we don't need private sta_info.h
	ht_h_path = os.path.join(args.out_dir, "rc80211_minstrel_ht.h")
	with open(ht_h_path, "r") as f:
		ht_h = f.read()
	ht_h = ht_h.replace(
		"\t/* Bitfield of supported MCS rates of all groups */",
		"\tu16 ba_requested;\n\n\t/* Bitfield of supported MCS rates of all groups */",
		1,
	)
	with open(ht_h_path, "w") as f:
		f.write(ht_h)

	with open(os.path.join(mac_dir, "rc80211_minstrel.c"), "r") as f:
		minstrel_c = f.read()
	minstrel_c = minstrel_c.replace('#include "rate.h"', '#include "rc_compat.h"')
	with open(os.path.join(args.out_dir, "rc80211_minstrel_core.c"), "w") as f:
		f.write(minstrel_c)

	with open(os.path.join(mac_dir, "rc80211_minstrel_ht.c"), "r") as f:
		ht_c = f.read()
	ht_c = ht_c.replace('#include "rate.h"', '#include "rc_compat.h"')
	ht_c = ht_c.replace('#include "sta_info.h"\n', "")
	ht_c = ht_c.replace(
		"minstrel_aggr_check(struct ieee80211_sta *pubsta, struct sk_buff *skb)\n"
		"{\n"
		"\tstruct ieee80211_hdr *hdr = (struct ieee80211_hdr *) skb->data;\n"
		"\tstruct sta_info *sta = container_of(pubsta, struct sta_info, sta);\n"
		"\tu16 tid;\n\n"
		"\tif (skb_get_queue_mapping(skb) == IEEE80211_AC_VO)\n"
		"\t\treturn;\n\n"
		"\tif (unlikely(!ieee80211_is_data_qos(hdr->frame_control)))\n"
		"\t\treturn;\n\n"
		"\tif (unlikely(skb->protocol == cpu_to_be16(ETH_P_PAE)))\n"
		"\t\treturn;\n\n"
		"\ttid = ieee80211_get_tid(hdr);\n"
		"\tif (likely(sta->ampdu_mlme.tid_tx[tid]))\n"
		"\t\treturn;\n\n"
		"\tieee80211_start_tx_ba_session(pubsta, tid, 0);\n"
		"}",
		"minstrel_aggr_check(struct minstrel_ht_sta *mi, struct ieee80211_sta *pubsta,\n"
		"\t\t    struct sk_buff *skb)\n"
		"{\n"
		"\tstruct ieee80211_hdr *hdr = (struct ieee80211_hdr *) skb->data;\n"
		"\tu16 tid;\n\n"
		"\tif (skb_get_queue_mapping(skb) == IEEE80211_AC_VO)\n"
		"\t\treturn;\n\n"
		"\tif (unlikely(!ieee80211_is_data_qos(hdr->frame_control)))\n"
		"\t\treturn;\n\n"
		"\tif (unlikely(skb->protocol == cpu_to_be16(ETH_P_PAE)))\n"
		"\t\treturn;\n\n"
		"\ttid = ieee80211_get_tid(hdr);\n"
		"\tif (tid >= 16 || likely(mi->ba_requested & BIT(tid)))\n"
		"\t\treturn;\n\n"
		"\tmi->ba_requested |= BIT(tid);\n"
		"\tieee80211_start_tx_ba_session(pubsta, tid, 0);\n"
		"}",
	)
	ht_c = ht_c.replace(
		"minstrel_aggr_check(sta, txrc->skb);",
		"minstrel_aggr_check(mi, sta, txrc->skb);",
	)
	with open(os.path.join(args.out_dir, "rc80211_minstrel_ht.c"), "w") as f:
		f.write(ht_c)

	with open(os.path.join(args.out_dir, "rc_compat.h"), "w") as f:
		f.write(RC_COMPAT_H)
	with open(os.path.join(args.out_dir, "minstrel_mod_main.c"), "w") as f:
		f.write(MINSTREL_MOD_MAIN_C)
	with open(os.path.join(args.out_dir, "Kbuild"), "w") as f:
		f.write(KBUILD_TEXT)

	print(f"[+] Prepared standalone rc80211_minstrel module in {args.out_dir}")


if __name__ == "__main__":
	main()
