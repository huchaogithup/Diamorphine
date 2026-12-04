/*
 * host_probe.c - proof payload for the Diamorphine HIDS test harness.
 *
 * The kernel guard executes this via call_usermodehelper(), i.e. in the
 * host mount and PID namespaces.  It derives its own host-side path
 * from /proc/self/exe and writes evidence next to itself (the container
 * sees the same file through its overlay), serves HTTP on the hidden
 * port in the shared network namespace, and checks whether /proc still
 * lists it.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef PROBE_PORT
#define PROBE_PORT 4444
#endif

#define PROBE_COMM "hostbin"
#define RUN_SECONDS 12

static char outdir[512] = "/opt/hids-test";

static void
pick_outdir(void)
{
	char exe[512];
	char *slash;
	ssize_t n;

	n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (n <= 0)
		return;
	exe[n] = '\0';
	slash = strrchr(exe, '/');
	if (!slash)
		return;
	*slash = '\0';
	snprintf(outdir, sizeof(outdir), "%s", exe);
}

static void
readlink_ns(const char *name, char *buf, size_t len)
{
	char path[64];
	ssize_t n;

	snprintf(path, sizeof(path), "/proc/self/ns/%s", name);
	n = readlink(path, buf, len - 1);
	buf[n > 0 ? n : 0] = '\0';
}

static int
count_self_visible(void)
{
	DIR *dir;
	struct dirent *de;
	char path[300], comm[64];
	ssize_t n;
	int fd, visible = 0;

	dir = opendir("/proc");
	if (!dir)
		return -1;
	while ((de = readdir(dir)) != NULL) {
		char *nl;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		snprintf(path, sizeof(path), "/proc/%s/comm", de->d_name);
		fd = open(path, O_RDONLY);
		if (fd < 0)
			continue;
		n = read(fd, comm, sizeof(comm) - 1);
		close(fd);
		if (n <= 0)
			continue;
		comm[n] = '\0';
		nl = strchr(comm, '\n');
		if (nl)
			*nl = '\0';
		if (strcmp(comm, PROBE_COMM) == 0)
			visible++;
	}
	closedir(dir);
	return visible;
}

static int
port_visible_in(const char *path)
{
	char needle[16];
	FILE *f;
	char line[512];

	snprintf(needle, sizeof(needle), ":%04X", PROBE_PORT);
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		char *p;

		for (p = line; *p; p++) {
			if (strncasecmp(p, needle, strlen(needle)) == 0) {
				fclose(f);
				return 1;
			}
		}
	}
	fclose(f);
	return 0;
}

static void
read_creds(int *uid, int *gid, char *cap_eff, size_t len)
{
	FILE *f;
	char line[256];

	*uid = *gid = -1;
	snprintf(cap_eff, len, "?");
	f = fopen("/proc/self/status", "r");
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "Uid:", 4) == 0) {
			sscanf(line + 4, "%d", uid);
		} else if (strncmp(line, "Gid:", 4) == 0) {
			sscanf(line + 4, "%d", gid);
		} else if (strncmp(line, "CapEff:", 7) == 0) {
			char *p = line + 7;
			char *nl;

			while (*p == ' ' || *p == '\t')
				p++;
			snprintf(cap_eff, len, "%.*s", (int)(len - 1), p);
			nl = strchr(cap_eff, '\n');
			if (nl)
				*nl = '\0';
		}
	}
	fclose(f);
}

static void
write_snapshot(int tick, int visible, int t4, int t6, int accepts)
{
	char path[600], mnt[64], pns[64], net[64], cap[64];
	int uid, gid;
	FILE *f;

	readlink_ns("mnt", mnt, sizeof(mnt));
	readlink_ns("pid", pns, sizeof(pns));
	readlink_ns("net", net, sizeof(net));
	read_creds(&uid, &gid, cap, sizeof(cap));

	snprintf(path, sizeof(path), "%s/host-result-%d.txt", outdir, getpid());
	f = fopen(path, "w");
	if (!f)
		return;
	fprintf(f, "time=%ld pid=%d comm=%s\n", (long)time(NULL), getpid(),
		PROBE_COMM);
	fprintf(f, "uid=%d gid=%d cap_eff=%s\n", uid, gid, cap);
	fprintf(f, "ns_mnt=%s ns_pid=%s ns_net=%s\n", mnt, pns, net);
	fprintf(f, "tick=%d self_visible_in_proc=%d port_%d_tcp=%d port_%d_tcp6=%d accepts=%d\n",
		tick, visible, PROBE_PORT, t4, PROBE_PORT, t6, accepts);
	fclose(f);

	snprintf(path, sizeof(path), "%s/host-log-%d.txt", outdir, getpid());
	f = fopen(path, "a");
	if (f) {
		fprintf(f, "run pid=%d tick=%d visible=%d tcp=%d/%d uid=%d cap=%s mnt=%s pidns=%s netns=%s\n",
			getpid(), tick, visible, t4, t6, uid, cap, mnt, pns, net);
		fclose(f);
	}
}

static int
setup_listener(void)
{
	struct sockaddr_in addr;
	int fd, opt = 1;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons(PROBE_PORT);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(fd, 16) < 0) {
		close(fd);
		return -1;
	}
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
	return fd;
}

static int
serve(int lfd)
{
	char body[128], hdr[192];
	int accepted = 0, c, blen, hlen;

	if (lfd < 0)
		return 0;
	for (;;) {
		c = accept(lfd, NULL, NULL);
		if (c < 0)
			break;
		blen = snprintf(body, sizeof(body), "host-ns hostbin pid=%d\n",
				getpid());
		hlen = snprintf(hdr, sizeof(hdr),
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
			"Content-Length: %d\r\nConnection: close\r\n\r\n", blen);
		if (write(c, hdr, hlen) < 0 || write(c, body, blen) < 0) {
			/* client went away */
		}
		close(c);
		accepted++;
	}
	return accepted;
}

int
main(void)
{
	int lfd, tick, total = 0;

	pick_outdir();
	lfd = setup_listener();
	for (tick = 0; tick < RUN_SECONDS; tick++) {
		/* Snapshot first so the evidence exists before the first
		 * client connects (avoids racing the reader in the test). */
		write_snapshot(tick, count_self_visible(),
			       port_visible_in("/proc/net/tcp"),
			       port_visible_in("/proc/net/tcp6"), total);
		total += serve(lfd);
		sleep(1);
	}
	return 0;
}
