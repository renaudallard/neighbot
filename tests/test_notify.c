/*
 * Test harness for format_delta(), format_timestamp() and the count of
 * notification children. notify.c is included to see that count.
 * Designed to run under valgrind for leak checking.
 */

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include "../notify.c"

/* globals required by the linker */
struct config          cfg;
volatile sig_atomic_t  quit;
volatile sig_atomic_t  save;

#define ASSERT(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); \
		return 1; \
	} \
} while (0)

static int
test_format_delta(void)
{
	char buf[64];

	format_delta(0, buf, sizeof(buf));
	ASSERT(strcmp(buf, "0 seconds") == 0, "delta 0");

	format_delta(30, buf, sizeof(buf));
	ASSERT(strcmp(buf, "30 seconds") == 0, "delta 30s");

	format_delta(61, buf, sizeof(buf));
	ASSERT(strcmp(buf, "1 minute") == 0, "delta 61s");

	format_delta(3601, buf, sizeof(buf));
	ASSERT(strcmp(buf, "1 hour") == 0, "delta 3601s");

	format_delta(86401, buf, sizeof(buf));
	ASSERT(strcmp(buf, "1 day") == 0, "delta 86401s");

	format_delta(-5, buf, sizeof(buf));
	ASSERT(strcmp(buf, "0 seconds") == 0, "delta negative clamp");

	printf("  format_delta: ok\n");
	return 0;
}

static int
test_format_timestamp(void)
{
	char buf[128];

	setenv("TZ", "UTC", 1);
	tzset();

	format_timestamp(0, buf, sizeof(buf));
	ASSERT(strstr(buf, "January") != NULL, "epoch should contain January");
	ASSERT(strstr(buf, "1970") != NULL, "epoch should contain 1970");
	ASSERT(strstr(buf, "00:00:00") != NULL, "epoch should contain 00:00:00");
	ASSERT(strstr(buf, "+0000") != NULL, "epoch UTC should contain +0000");

	printf("  format_timestamp: ok\n");
	return 0;
}

static void
pause_10ms(void)
{
	struct timespec ts = { 0, 10 * 1000 * 1000 };

	nanosleep(&ts, NULL);
}

/* Reap until no notification child is left. Returns -1 if one stays. */
static int
reap_all(void)
{
	for (int i = 0; i < 3000 && notify_inflight > 0; i++) {
		notify_reap_children();
		pause_10ms();
	}
	return notify_inflight == 0 ? 0 : -1;
}

/*
 * Only notification children are counted against the cap: reaping
 * another child, as one a launcher left or an orphan handed to neighbot
 * as PID 1 of a namespace, frees no slot.
 */
static int
test_child_count(void)
{
	int p[2], started = 0, i;
	pid_t other;

	/* children inherit unwritten output, which valgrind flushes when
	 * each one exits */
	fflush(stdout);
	ASSERT(pipe(p) == 0, "pipe");
	for (i = 0; i < NOTIFY_MAX_INFLIGHT; i++) {
		int r = notify_fork();

		if (r == 0) {
			char c;

			close(p[1]);
			if (read(p[0], &c, 1) < 0)
				_exit(1);
			_exit(0);
		}
		started += r == 1;
	}
	ASSERT(started == NOTIFY_MAX_INFLIGHT, "children up to the cap");

	other = fork();
	if (other == 0)
		_exit(0);
	ASSERT(other > 0, "fork");
	for (i = 0; i < 500 && kill(other, 0) == 0; i++) {
		notify_reap_children();
		pause_10ms();
	}
	ASSERT(kill(other, 0) < 0 && errno == ESRCH, "other child not reaped");
	ASSERT(notify_inflight == NOTIFY_MAX_INFLIGHT,
	    "another child freed a notification slot");

	close(p[0]);
	close(p[1]);
	ASSERT(reap_all() == 0, "notification children not counted down");

	printf("  child count: ok\n");
	return 0;
}

/* A child that has ended but is not reaped yet frees its slot when a
 * notification is due at the cap: it is reaped first. */
static int
test_reap_at_cap(void)
{
	siginfo_t si;
	int i, r;

	fflush(stdout);
	for (i = 0; i < NOTIFY_MAX_INFLIGHT; i++) {
		r = notify_fork();
		if (r == 0)
			_exit(0);
		ASSERT(r == 1, "children up to the cap");
	}
	/* let them all end, without reaping them */
	for (i = 0; i < NOTIFY_MAX_INFLIGHT; i++) {
		memset(&si, 0, sizeof(si));
		while (waitid(P_PID, (id_t)notify_pids[i], &si,
		    WEXITED | WNOWAIT) < 0 && errno == EINTR)
			;
	}
	r = notify_fork();
	if (r == 0)
		_exit(0);
	ASSERT(r == 1, "a notification was refused with no child running");
	ASSERT(reap_all() == 0, "notification children not counted down");

	printf("  reap at the cap: ok\n");
	return 0;
}

/* A child ended by its alarm is logged, as its mail may be lost, but not
 * one that ends by itself or is stopped with the daemon. */
static int
test_timeout_logged(void)
{
	static const int sigs[] = { 0, SIGTERM, SIGALRM };
	ssize_t len[3];
	char buf[3][256];
	int s[2], err;

	fflush(stdout);
	ASSERT(socketpair(AF_UNIX, SOCK_DGRAM, 0, s) == 0, "socketpair");
	err = dup(STDERR_FILENO);
	ASSERT(err >= 0 && dup2(s[1], STDERR_FILENO) >= 0, "dup");
	for (int i = 0; i < 3; i++) {
		if (notify_fork() == 0) {
			if (sigs[i] != 0)
				raise(sigs[i]);
			_exit(0);
		}
		reap_all();
		len[i] = recv(s[0], buf[i], sizeof(buf[i]) - 1, MSG_DONTWAIT);
		buf[i][len[i] > 0 ? len[i] : 0] = '\0';
	}
	dup2(err, STDERR_FILENO);
	close(err);
	close(s[0]);
	close(s[1]);
	ASSERT(notify_inflight == 0, "notification children not counted down");
	ASSERT(len[0] < 0 && len[1] < 0, "an ordinary end was logged");
	ASSERT(strstr(buf[2], "took more than 120 seconds") != NULL,
	    "a child ended by its alarm was not logged");

	printf("  timeout logged: ok\n");
	return 0;
}

#define SM_STUB "tmp/test_notify_sendmail"
#define SM_OUT  "tmp/test_notify_sigign"

/* sendmail does not inherit the SIGPIPE that neighbot ignores: an ignored
 * signal stays ignored across exec */
static int
test_sendmail_sigpipe(void)
{
	unsigned long long ign = 0;
	char line[128];
	FILE *fp;
	int found = 0;

	if (access("/proc/self/status", R_OK) != 0) {
		printf("  sendmail SIGPIPE: skipped, no /proc\n");
		return 0;
	}
	mkdir("tmp", 0755);
	fp = fopen(SM_STUB, "w");
	ASSERT(fp != NULL, "cannot write the sendmail stub");
	fprintf(fp, "#!/bin/sh\ncat > /dev/null\n"
	    "grep -e SigIgn /proc/self/status > %s\n", SM_OUT);
	fclose(fp);
	ASSERT(chmod(SM_STUB, 0755) == 0, "chmod");
	unlink(SM_OUT);

	cfg.sendmail = SM_STUB;
	cfg.mailto = "root";
	signal(SIGPIPE, SIG_IGN);
	fflush(stdout);
	fp = notify_report_open("test");
	ASSERT(fp != NULL, "notify_report_open failed");
	fputs("body\n", fp);
	ASSERT(notify_report_close(fp) == 0, "the sendmail stub failed");
	signal(SIGPIPE, SIG_DFL);

	fp = fopen(SM_OUT, "r");
	ASSERT(fp != NULL, "the sendmail stub wrote nothing");
	if (fgets(line, sizeof(line), fp) != NULL &&
	    sscanf(line, "SigIgn: %llx", &ign) == 1)
		found = 1;
	fclose(fp);
	unlink(SM_OUT);
	unlink(SM_STUB);
	ASSERT(found, "no SigIgn line from the sendmail stub");
	ASSERT((ign & (1ULL << (SIGPIPE - 1))) == 0,
	    "sendmail runs with SIGPIPE ignored");

	printf("  sendmail SIGPIPE: ok\n");
	return 0;
}

int
main(void)
{
	int rc = 0;

	cfg.quiet = 1;

	printf("test_notify:\n");
	rc |= test_format_delta();
	rc |= test_format_timestamp();
	/* as reset_signals() does for the daemon: an ignored SIGCHLD
	 * would have the children reaped before notify_reap_children() */
	signal(SIGCHLD, SIG_DFL);
	rc |= test_child_count();
	rc |= test_reap_at_cap();
	rc |= test_timeout_logged();
	rc |= test_sendmail_sigpipe();

	if (rc == 0)
		printf("test_notify: all tests passed\n");
	return rc;
}
