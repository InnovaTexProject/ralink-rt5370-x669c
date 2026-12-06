#!/system/bin/sh
MODDIR="${0%/*}"
[ -f "$MODDIR/auto_load" ] || exit 0

# Anti-bootloop fuse: if previous boot crashed during insmod, abort autoload
if [ -f "$MODDIR/.loading_lock" ]; then
  mv "$MODDIR/auto_load" "$MODDIR/auto_load.disabled_after_crash"
  rm -f "$MODDIR/.loading_lock"
  echo "[!] Previous autoload did not complete cleanly; disabled auto_load." >"$MODDIR/ralink.log"
  exit 1
fi

touch "$MODDIR/.loading_lock"
while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
done
sleep 3
sh "$MODDIR/bin/rt5370-load"
rc=$?
rm -f "$MODDIR/.loading_lock"
exit "$rc"
