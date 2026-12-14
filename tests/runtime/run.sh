#!/bin/sh
# Run the Project 7 runtime tests and keep, per test, the runner output and
# the kernel log lines it produced. Needs root (loads BPF schedulers).
# Usage (in the VM): sudo sh ~/linux/tools/testing/selftests/sched_ext/run.sh
# Output: ~/p7-runtime-YYYYMMDD-HHMMSS.log (separate clean log per run).
cd "$(dirname "$0")"
HOME_DIR=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)
STAMP=$(date +%Y%m%d-%H%M%S)
LOG="$HOME_DIR/p7-runtime-$STAMP.log"
: > "$LOG"

debug_locks() { grep -m1 "debug_locks" /proc/lockdep_stats 2>/dev/null | tr -s ' '; }

run() {
	./runner -l | grep -qx "$1" || return 0
	echo "===== $1 ($(date +%T))" >> "$LOG"
	echo "lockdep before: $(debug_locks)" >> "$LOG"
	m="p7-marker-$1-$$-$(date +%s%N)"	# unique per run: an earlier run's marker must not match
	echo "$m" > /dev/kmsg
	./runner -t "$1" >> "$LOG" 2>&1
	echo "runner exit: $?" >> "$LOG"
	echo "--- kernel log since start of $1:" >> "$LOG"
	dmesg | sed -n "/$m/,\$p" | tail -n +2 >> "$LOG"
	echo "lockdep after: $(debug_locks)" >> "$LOG"
}

uname -r >> "$LOG"
# satisfy tests first; J31 last, because lockdep may switch itself off after its first report
run p7_select_cpu_affinity
run p7_dsq_iter_snapshot
run p7_destroy_dsq
run p7_sub_select_cpu
chown "${SUDO_USER:-root}" "$LOG"
echo "done: $LOG"
grep -E "^(ok|not ok)|P7 |suspicious|WARNING|ext_internal.h" "$LOG"
