#!/system/bin/sh

module=${0%/*}
controller=$module/affinityctl
rules=$module/rules
legacy=/data/adb/modules/AppOpt_Aloazny
scene=/data/user/0/com.omarea.vtools/files/xiaocaiye_a11y_state
games=/data/user/0/com.omarea.vtools/shared_prefs/games.xml
display=/sys/class/backlight/panel0-backlight/brightness

# The retired AppOpt module can supply a fallback if still installed.
[ -f "$module/active" ] || exit 0
[ ! -d "$legacy" ] || [ -f "$legacy/disable" ] || exit 0

if [ "${1:-}" = reload ]; then
	[ -f "$module/ready" ] && ! pidof AppOpt >/dev/null || exit 1
	"$controller" check "$rules" >/dev/null && "$controller" adapt-load "$rules"
	exit $?
fi

exec >> "$module/service.log" 2>&1
echo "$(date '+%F %T') starting kernel affinity policy"
if "$controller" probe >/dev/null 2>&1 && ! "$controller" status 2>/dev/null | grep -qx 'rules=0'; then
	echo 'Affinity rules already have an owner'
	exit 1
fi
watcher=
owned=

rollback() {
	trap - EXIT HUP INT TERM
	rm -f "$module/ready"
	case "$(getprop sys.powerctl)" in
		reboot*|shutdown*) return 0 ;;
	esac
	if [ -n "$watcher" ]; then
		kill "$watcher" 2>/dev/null
		wait "$watcher"
	fi
	if [ -n "$owned" ] && ! "$controller" clear >/dev/null; then
		echo 'Could not clear kernel affinity policy'
		return 1
	fi
	rm -f "$module/active" "$legacy/disable"
	if ! pidof AppOpt >/dev/null && [ -f "$legacy/service.sh" ]; then
		sh "$legacy/service.sh" >> "$module/rollback.log" 2>&1
	fi
	echo "$(date '+%F %T') restored AppOpt"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
rm -f "$module/ready"

"$controller" status 2>/dev/null | grep -qx 'game_tgid=0' || exit 1
! pidof AppOpt >/dev/null || exit 1
"$controller" check "$rules" >/dev/null || exit 1

# Wait for Android's initial cpuset setup and service launches to finish.
until [ "$(getprop sys.boot_completed)" = 1 ]; do
	sleep 2
done

# Load the static configuration while the credential-encrypted Scene state is
# unavailable. Once the watcher publishes context, adaptive rules take effect.
owned=1
"$controller" adapt-load "$rules" || exit 1
until [ -d "${scene%/*}" ] && [ -d "${games%/*}" ] && [ -r "$display" ]; do
	sleep 5
done
"$controller" watch-games "$scene" "$display" "$games" &
watcher=$!
tries=0
until "$controller" status 2>/dev/null | grep -q '^foreground=[^-]' || [ "$tries" -ge 20 ]; do
	kill -0 "$watcher" 2>/dev/null || exit 1
	tries=$((tries + 1))
	sleep 0.1
done
kill -0 "$watcher" 2>/dev/null || exit 1
: > "$module/ready"
wait "$watcher"
