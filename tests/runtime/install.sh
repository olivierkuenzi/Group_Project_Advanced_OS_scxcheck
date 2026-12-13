#!/bin/sh
# Copy the Project 7 runtime tests into the VM's sched_ext selftests, register
# them in the Makefile (once), and build the runner. No root needed.
# Usage (on the Mac, from the repo root): sh tests/runtime/install.sh
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
DST='~/linux/tools/testing/selftests/sched_ext'
TESTS=""
for f in "$HERE"/p7_*.c; do
	case "$f" in
		*.bpf.c) continue ;;
	esac
	TESTS="$TESTS $(basename "$f" .c)"
done

scp -q "$HERE"/p7_*.c "$HERE"/p7_*.h "$HERE"/run.sh utmvm:"$DST"/
ssh utmvm "cd $DST && for t in $TESTS; do
	grep -q \"^	\$t	*\\\\\\\\\$\" Makefile || sed -i \"/^	cyclic_kick_wait/a \\\\	\$t			\\\\\\\\\" Makefile
done && grep -n p7_ Makefile && make LLVM=1 -j6 > p7-build.log 2>&1; echo BUILD_EXIT=\$?; tail -5 p7-build.log; ./runner -l | grep p7_"
