/*
 * #42: file operations on granted directories, one per argument pair, each
 * printed with its result: "ls PATH", "cat PATH", "write PATH TEXT",
 * "mkdir PATH", "rm PATH", "rmdir PATH", "mv PATH NEW", "sum PATH" (size and
 * a checksum), "big PATH MIB" (MIB MiB of data), "exit CODE", "trap -". Exit 0
 * whatever the results, unless asked: the output says.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void res(const char *op, const char *path, int rc)
{
	printf("%s %s: %s\n", op, path, rc ? strerror(errno) : "ok");
}

int main(int argc, char **argv)
{
	int i;

	for (i = 1; i + 1 < argc; i += 2) {
		const char *op = argv[i], *p = argv[i + 1];

		if (!strcmp(op, "ls")) {
			DIR *d = opendir(p);
			struct dirent *e;

			if (!d) {
				res(op, p, -1);
				continue;
			}
			while ((e = readdir(d)))
				if (strcmp(e->d_name, ".") &&
				    strcmp(e->d_name, ".."))
					printf("  %s\n", e->d_name);
			closedir(d);
			res(op, p, 0);
		} else if (!strcmp(op, "cat")) {
			char buf[4096];
			ssize_t n;
			int fd = open(p, O_RDONLY);

			if (fd < 0) {
				res(op, p, -1);
				continue;
			}
			while ((n = read(fd, buf, sizeof(buf))) > 0)
				fwrite(buf, 1, (size_t)n, stdout);
			close(fd);
			res(op, p, n < 0 ? -1 : 0);
		} else if (!strcmp(op, "write") && i + 2 < argc) {
			int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			const char *t = argv[++i + 1];

			if (fd < 0 || write(fd, t, strlen(t)) < 0) {
				res(op, p, -1);
				if (fd >= 0)
					close(fd);
				continue;
			}
			res(op, p, close(fd));
		} else if (!strcmp(op, "sum")) {
			unsigned char buf[4096];
			unsigned long long n = 0, sum = 0;
			ssize_t k, j;
			int fd = open(p, O_RDONLY);

			if (fd < 0) {
				res(op, p, -1);
				continue;
			}
			while ((k = read(fd, buf, sizeof(buf))) > 0)
				for (j = 0; j < k; j++, n++)
					sum = sum * 31 + buf[j];
			close(fd);
			printf("%s: %llu bytes, sum %llu\n", p, n, sum);
			res(op, p, k < 0 ? -1 : 0);
		} else if (!strcmp(op, "mkdir")) {
			res(op, p, mkdir(p, 0755));
		} else if (!strcmp(op, "rm")) {
			res(op, p, unlink(p));
		} else if (!strcmp(op, "rmdir")) {
			res(op, p, rmdir(p));
		} else if (!strcmp(op, "mv") && i + 2 < argc) {
			res(op, p, rename(p, argv[++i + 1]));
		} else if (!strcmp(op, "big") && i + 2 < argc) {
			static char chunk[1 << 20];
			int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			long n = atol(argv[++i + 1]);
			int rc = fd < 0 ? -1 : 0;

			memset(chunk, 'b', sizeof(chunk));
			while (!rc && n-- > 0)
				rc = write(fd, chunk, sizeof(chunk)) ==
					     (ssize_t)sizeof(chunk)
					 ? 0
					 : -1;
			if (fd >= 0)
				close(fd);
			res(op, p, rc);
		} else if (!strcmp(op, "exit")) {
			fflush(stdout);
			exit(atoi(p));
		} else if (!strcmp(op, "trap")) {
			fflush(stdout);
			__builtin_trap();
		} else {
			printf("%s: unknown\n", op);
		}
	}
	return 0;
}
