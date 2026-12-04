/*
 * dia-rmmod: unload the Diamorphine test module even when it has hidden
 * its sysfs directory.
 *
 * The standard rmmod refuses to unload a module whose
 * /sys/module/<name>/holders file is missing.  This helper makes the
 * module visible again (signal 63) and then calls delete_module(2)
 * directly.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile sig_atomic_t got_sig63;

static void
sig63_handler(int sig)
{
	(void)sig;
	got_sig63 = 1;
}

static int
module_visible(const char *name)
{
	FILE *f;
	char line[512];
	size_t n = strlen(name);

	f = fopen("/proc/modules", "r");
	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, name, n) == 0 && line[n] == ' ') {
			fclose(f);
			return 1;
		}
	}
	fclose(f);
	return 0;
}

int
main(int argc, char **argv)
{
	const char *name = argc > 1 ? argv[1] : "diamorphine";
	struct sigaction sa;
	long ret;

	if (!module_visible(name)) {
		/*
		 * A hidden module is absent from /proc/modules.  Signal 63
		 * makes it visible again.  If the module is not loaded, the
		 * signal reaches our handler instead of the module's kill
		 * hook; send it to ourselves so the caller is unaffected.
		 */
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = sig63_handler;
		sigemptyset(&sa.sa_mask);
		sigaction(63, &sa, NULL);

		kill(getpid(), 63);
		if (got_sig63) {
			fprintf(stderr, "%s: not loaded\n", name);
			return 1;
		}
	}

	ret = syscall(SYS_delete_module, name, O_NONBLOCK);
	if (ret < 0) {
		fprintf(stderr, "delete_module(%s): %s\n", name,
			strerror(errno));
		return 1;
	}
	return 0;
}
