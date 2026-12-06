#!/system/bin/sh
SKIPUNZIP=0

EXPECTED_UNAME="4.19.191-00599-ga938e9a36bef-dirty"
CUR_UNAME="$(uname -r)"

ui_print "**************************************************"
ui_print "  InnovaTex Ralink RT5370 USB Wi-Fi Pack (X669C)  "
ui_print "**************************************************"
ui_print "- Kernel: $CUR_UNAME"

if [ "$CUR_UNAME" != "$EXPECTED_UNAME" ]; then
  ui_print "! WARNING: Kernel release differs from target!"
  ui_print "! Expected: $EXPECTED_UNAME"
  ui_print "! Current : $CUR_UNAME"
  abort "! Aborting to prevent loading mismatched kernel modules."
fi

ui_print "- Installing modules, firmware, and loader scripts..."
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
[ -f "$MODPATH/service.sh" ] && set_perm "$MODPATH/service.sh" 0 0 0755

ui_print "- Firmware path: /system/vendor/firmware/rt2870.bin"
ui_print "- Kernel modules: $MODPATH/modules/*.ko"
ui_print "- Auto-load on boot is OFF by default for safety."
ui_print "- Manual test after reboot:"
ui_print "  su -c /data/adb/modules/innovatex_ralink_rt5370/bin/rt5370-load"
ui_print "- Enable boot autoload only after manual test succeeds:"
ui_print "  su -c 'touch /data/adb/modules/innovatex_ralink_rt5370/auto_load'"
