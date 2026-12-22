/*
 * feed: deliver one input to a benchmark device in a single write().
 *
 *   feed [-d /dev/target] <hex-bytes>      e.g. feed 41424344
 *   feed [-d /dev/target] -f <file>        raw bytes from a file ("-" = stdin)
 *
 * Prints the device status line after the write ("status=... code=...").
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_INPUT 65536

static int hexval(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

int main(int argc, char **argv)
{
	static unsigned char buf[MAX_INPUT];
	const char *dev = "/dev/target";
	const char *file = NULL;
	const char *hex = NULL;
	size_t len = 0;
	int i, fd;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-d") && i + 1 < argc)
			dev = argv[++i];
		else if (!strcmp(argv[i], "-f") && i + 1 < argc)
			file = argv[++i];
		else
			hex = argv[i];
	}
	if (file) {
		int in = strcmp(file, "-") ? open(file, O_RDONLY) : 0;
		ssize_t n;

		if (in < 0) { perror(file); return 2; }
		while (len < sizeof(buf) && (n = read(in, buf + len, sizeof(buf) - len)) > 0)
			len += (size_t)n;
	} else if (hex) {
		size_t hl = strlen(hex);

		if (hl % 2 || hl / 2 > sizeof(buf)) { fprintf(stderr, "bad hex length\n"); return 2; }
		for (len = 0; len < hl / 2; len++) {
			int hi = hexval(hex[2 * len]), lo = hexval(hex[2 * len + 1]);

			if (hi < 0 || lo < 0) { fprintf(stderr, "bad hex digit\n"); return 2; }
			buf[len] = (unsigned char)(hi << 4 | lo);
		}
	} else {
		fprintf(stderr, "usage: feed [-d dev] <hex> | -f <file>\n");
		return 2;
	}

	fd = open(dev, O_RDWR);
	if (fd < 0) { perror(dev); return 2; }
	if (write(fd, buf, len) != (ssize_t)len) { perror("write"); return 1; }
	close(fd);

	fd = open(dev, O_RDONLY);
	if (fd >= 0) {
		char status[128];
		ssize_t n = read(fd, status, sizeof(status) - 1);

		if (n > 0) { status[n] = 0; fputs(status, stdout); }
		close(fd);
	}
	return 0;
}
