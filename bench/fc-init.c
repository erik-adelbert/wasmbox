/* SPDX-License-Identifier: Apache-2.0 */
/*
 * #45: /init of the Firecracker baseline's guest (bench/m2_baselines.py).
 * Mounts /proc, runs the command in /cmd (one argument per line, at most
 * 16), prints "fc-init: exit N" on the console, and powers the VM off: the
 * guest's whole life is one run, as in WasmBox. Static, so the root
 * filesystem needs no libc of its own beyond what the command uses.
 */
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_ARGS 16

int main(void)
{
	static char buf[4096];
	char *argv[MAX_ARGS + 1];
	int argc = 0, status = 0, code = 255;
	char *line, *save = NULL;
	size_t n;
	FILE *f;
	pid_t pid;

	mount("proc", "/proc", "proc", 0, NULL);
	f = fopen("/cmd", "r");
	if (!f) {
		puts("fc-init: no /cmd");
		goto off;
	}
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = '\0';
	for (line = strtok_r(buf, "\n", &save); line && argc < MAX_ARGS;
	     line = strtok_r(NULL, "\n", &save))
		argv[argc++] = line;
	argv[argc] = NULL;
	if (!argc) {
		puts("fc-init: empty /cmd");
		goto off;
	}
	fflush(stdout);
	pid = fork();
	if (pid == 0) {
		execv(argv[0], argv);
		_exit(127);
	}
	if (pid > 0 && waitpid(pid, &status, 0) == pid) {
		if (WIFEXITED(status))
			code = WEXITSTATUS(status);
		else
			code = 128 + WTERMSIG(status);
	}
off:
	printf("fc-init: exit %d\n", code);
	fflush(stdout);
	sync();
	reboot(RB_POWER_OFF);
	return 0;
}
