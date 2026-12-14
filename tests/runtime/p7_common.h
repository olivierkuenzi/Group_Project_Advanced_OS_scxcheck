/* SPDX-License-Identifier: GPL-2.0 */
/* Project 7 runtime tests: workers that sleep and wake up a lot. */
#ifndef __P7_COMMON_H
#define __P7_COMMON_H

#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * Fork @n workers that run for @secs seconds: short sleeps (each wakeup goes
 * through ops.select_cpu) and short spins. With @reaffine, each worker keeps
 * moving itself to a different set of one or two CPUs.
 */
static inline void p7_run_workers(int n, int secs, int reaffine)
{
	int ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	pid_t pids[256];
	int i;

	if (n > 256)
		n = 256;
	for (i = 0; i < n; i++) {
		pids[i] = fork();
		if (pids[i] == 0) {
			time_t end = time(NULL) + secs;
			unsigned int k = i;

			while (time(NULL) < end) {
				volatile unsigned long spin;

				if (reaffine && (k % 8) == 0) {
					cpu_set_t set;

					CPU_ZERO(&set);
					CPU_SET(k % ncpu, &set);
					if (k % 3)
						CPU_SET((k * 7 + 3) % ncpu, &set);
					sched_setaffinity(0, sizeof(set), &set);
				}
				usleep(200 + (k % 5) * 100);
				for (spin = 0; spin < 20000; spin++)
					;
				k++;
			}
			_exit(0);
		}
	}
	for (i = 0; i < n; i++)
		if (pids[i] > 0)
			waitpid(pids[i], NULL, 0);
}

#endif
