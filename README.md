# Ralink RT5370 USB Wi-Fi APatch Module for Infinix HOT 30i (X669C)

Out-of-tree kernel module pack (`rt2800usb`, `rt2800lib`, `rt2x00usb`, `rt2x00lib`, `eeprom_93cx6`, and standalone `rc80211_minstrel`) + `rt2870.bin` firmware built cleanly via GitHub Actions against stock `X669C` `4.19.191-00599-ga938e9a36bef-dirty` ABI (`CONFIG_MODVERSIONS=y`, Clang `11.0.1` r383902, `ld.lld`).

## Why `rc80211_minstrel.ko` is included
Stock Infinix HOT 30i `Image` has `CONFIG_MAC80211=y` and `ieee80211_rate_control_register` exported, **but** `# CONFIG_MAC80211_RC_MINSTREL is not set` and `CONFIG_MAC80211_RC_DEFAULT=""`. Without a registered rate-control algorithm, `rt2800usb` fails `ieee80211_register_hw()` with `-ENOENT`.
`rc80211_minstrel.ko` registers both `minstrel` and `minstrel_ht` using public `<net/mac80211.h>` APIs, and `rt2x00dev.c` explicitly requests `"minstrel_ht"`.

## ABI Verification
1. `symvers/x669c_vmlinux.symvers`: all 12,546 exported `vmlinux` CRCs extracted directly from the stock `X669C` boot kernel `Image`.
2. `scripts/verify_abi.py`:
   - Computes `genksyms` CRCs for core `usb`, `mac80211`, `netdev`, `sk_buff`, `firmware`, and `module` headers and asserts 100% match against `x669c_vmlinux.symvers`.
   - Audits every compiled `.ko` ELF `.modinfo` (`vermagic`), `__versions` CRCs, and `.symtab` `UNDEF` symbols.

## Usage on Phone (Manual Test First!)
1. Flash `Ralink-RT5370-X669C-APatch-v1.0.zip` in APatch -> Reboot.
2. Auto-load at boot is **OFF by default**. Test safely via ADB / Termux root:
   ```sh
   su -c /data/adb/modules/innovatex_ralink_rt5370/bin/rt5370-load
   ```
3. Plug in USB OTG + Ralink RT5370 (`148f:5370`) and verify `wlan1` + `dmesg`.
4. Only after confirming clean stability, enable boot autoload:
   ```sh
   su -c 'touch /data/adb/modules/innovatex_ralink_rt5370/auto_load'
   ```
