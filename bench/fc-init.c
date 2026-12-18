/* SPDX-License-Identifier: Apache-2.0 */
/*
 * #45: /init of the Firecracker baseline's guest (bench/m2_baselines.py).
 * Mounts /proc, runs the command in /cmd, prints "fc-init: exit N" on the
 * console, and powers the VM off: the guest's whole life is one run, as in
 * WasmBox. /cmd: one argument per line (LF; a trailing CR is dropped; no
 * empty arguments), at most 16, at most 4095 bytes; anything more is refused
 * (exit 254), never cut. Static, so the root filesystem needs no libc of its
 * own beyond what the command uses.
 */
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_ARGS 16
#define REFUSED 254

static int parse(char *buf, char **argv)
{
	char *line, *save = NULL;
	size_t len;
	int argc = 0;

	for (line = strtok_r(buf, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		len = strlen(line);
		if (len && line[len - 1] == '\r')
			line[len - 1] = '\0';
		if (!*line)
			continue;
		if (argc == MAX_ARGS) {
			printf("fc-init: /cmd has more than %d arguments\n",
			       MAX_ARGS);
			return -1;
		}
		argv[argc++] = line;
	}
	argv[argc] = NULL;
	return argc;
}

int main(void)
{
	static char buf[4096];
	char *argv[MAX_ARGS + 1];
	int argc, status = 0, code = 255;
	size_t n;
	FILE *f;
	pid_t pid;

	if (mount("proc", "/proc", "proc", 0, NULL))
		perror("fc-init: mount /proc");
	f = fopen("/cmd", "r");
	if (!f) {
		perror("fc-init: /cmd");
		goto off;
	}
	n = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	if (n == sizeof(buf)) {
		printf("fc-init: /cmd is longer than %zu bytes\n",
		       sizeof(buf) - 1);
		code = REFUSED;
		goto off;
	}
	buf[n] = '\0';
	argc = parse(buf, argv);
	if (argc <= 0) {
		if (!argc)
			puts("fc-init: empty /cmd");
		code = REFUSED;
		goto off;
	}
	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		perror("fc-init: fork");
		goto off;
	}
	if (pid == 0) {
		execv(argv[0], argv);
		perror(argv[0]);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) == pid) {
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
	perror("fc-init: reboot");
	for (;;) /* PID 1 must not return: the kernel would panic */
		pause();
}
