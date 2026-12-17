/* SPDX-License-Identifier: Apache-2.0 */
/*
 * rusage OUTFILE CMD [ARG...]: runs CMD, exits with its status, and writes its
 * peak RSS (wait4's ru_maxrss, KiB) to OUTFILE.
 *
 * Linux carries a process's ru_maxrss across exec, so a command spawned
 * straight from Python reports at least Python's own RSS. This helper is
 * small and static: what it passes on is its own floor, which bench/m1.py
 * measures (rusage OUTFILE /bin/true) and records next to the results.
 */
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char *argv[])
{
	struct rusage ru;
	int status;
	pid_t pid;
	FILE *f;

	if (argc < 3) {
		fputs("usage: rusage OUTFILE CMD [ARG...]\n", stderr);
		return 2;
	}
	pid = fork();
	if (pid < 0)
		return 2;
	if (pid == 0) {
		execvp(argv[2], argv + 2);
		_exit(127);
	}
	if (wait4(pid, &status, 0, &ru) < 0)
		return 2;
	f = fopen(argv[1], "w");
	if (!f || fprintf(f, "%ld\n", ru.ru_maxrss) < 0 || fclose(f))
		return 2;
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	return 128 + WTERMSIG(status);
}
