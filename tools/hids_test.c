/*
 * Benign test fixture for the Diamorphine HIDS test harness.
 *
 * Binds a TCP port (default 4444), prints its pid and port, then sleeps
 * forever.  It does not execute commands, spawn shells or talk to any
 * remote host -- it only gives the harness a long-lived process with a
 * socket that can be hidden and re-spawned.
 *
 * Build:   make -C tools
 * Run:     ./hids-test [port]
 *
 * The process name (comm) is the executable basename, "hids-test",
 * which matches the module's default target_comm.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct sockaddr_in addr;
	FILE *pidfile;
	int port = argc > 1 ? atoi(argv[1]) : 4444;
	int opt = 1;
	int fd;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("socket");
		return 1;
	}

	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
		perror("setsockopt");
		return 1;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons((unsigned short)port);

	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("bind");
		return 1;
	}
	if (listen(fd, 16) < 0) {
		perror("listen");
		return 1;
	}

	pidfile = fopen("/tmp/hids-test.pid", "w");
	if (pidfile) {
		fprintf(pidfile, "%d\n", getpid());
		fclose(pidfile);
	}

	printf("pid=%d port=%d\n", getpid(), port);
	fflush(stdout);

	for (;;)
		pause();

	return 0;
}
