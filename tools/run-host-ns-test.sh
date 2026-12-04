#!/bin/sh
# Run the Diamorphine harness against a payload that executes in the
# host mount/PID namespaces (the kernel's call_usermodehelper context).
#
# In an overlayfs container every file created inside the container also
# exists on the host at <upperdir>/<path>.  The script compiles a static
# probe, points target_path at the host-side path, and then proves that
# the payload is running outside the container: it serves HTTP on the
# shared network namespace and writes its own findings next to itself
# (visible in the container through the overlay).
#
# Usage: PORT=18080 ./tools/run-host-ns-test.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
KO="$HERE/../diamorphine.ko"
DIR=/opt/hids-test
BIN="$DIR/hostbin"
PORT=${PORT:-4444}

# Start clean if a previous instance is loaded.  A hidden module has no
# /sys/module entry, so use the bundled helper (unhide + delete_module).
RMHELPER="$HERE/../bin/dia-rmmod"
[ -x "$RMHELPER" ] || RMHELPER="$HERE/dia-rmmod"
if [ -x "$RMHELPER" ]; then
	"$RMHELPER" diamorphine >/dev/null 2>&1 || true
elif [ -d /sys/module/diamorphine ]; then
	kill -63 0 2>/dev/null || true
	rmmod diamorphine 2>/dev/null || true
fi

mkdir -p "$DIR"
cc -static -O2 -Wall -Wextra -DPROBE_PORT="$PORT" -o "$BIN" \
	"$HERE/host_probe.c"
chmod 755 "$BIN"

# Host-side path of the container overlay's upper directory.
UPPER=$(awk '$5 == "/" {
	for (i = 1; i <= NF; i++) {
		n = split($i, a, ",")
		for (j = 1; j <= n; j++)
			if (a[j] ~ /^upperdir=/) {
				sub(/^upperdir=/, "", a[j])
				print a[j]
				exit
			}
	}
}' /proc/self/mountinfo)

if [ -n "${UPPER:-}" ]; then
	HOSTBIN="$UPPER$BIN"
else
	HOSTBIN="$BIN"
fi

echo "container binary: $BIN"
echo "target_path     : $HOSTBIN"

insmod "$KO" target_path="$HOSTBIN" target_comm=hostbin \
	hide_port="$PORT" guard_interval_ms=1000

# The loader's out-of-tree/signature warnings are emitted before the
# module's init and cannot be suppressed from inside the module; flush
# them from the kernel ring buffer.  journald may have already captured
# them, and the OOT/unsigned taint bits are sticky.
dmesg -c >/dev/null 2>&1 || true
[ -w /proc/sys/kernel/tainted ] && \
	echo 0 > /proc/sys/kernel/tainted 2>/dev/null || true

echo "waiting for the payload service..."
curl -sS --retry 20 --retry-connrefused --retry-delay 1 \
	"http://127.0.0.1:$PORT/" || true

echo "--- host-result snapshot ---"
RESULT=$(ls -t "$DIR"/host-result-*.txt 2>/dev/null | head -1 || true)
if [ -n "${RESULT:-}" ]; then
	cat "$RESULT"
else
	echo "(no snapshot yet)"
fi

echo "--- host-log tail ---"
LOG=$(ls -t "$DIR"/host-log-*.txt 2>/dev/null | head -1 || true)
if [ -n "${LOG:-}" ]; then
	tail -4 "$LOG"
else
	echo "(no log yet)"
fi

echo "--- dmesg ---"
dmesg | grep -i diamorphine | tail -8
