/*
 * Test harness for format_delta(), format_timestamp(), the mails and the
 * notification children. notify.c is included to see their count.
 * Designed to run under valgrind for leak checking.
 */

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <errno.h>
#include <netdb.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

/* The code of a child that runs in the test itself would end it at once
 * with exit status 0: tell that instead. */
static pid_t test_pid;

static _Noreturn void
child_exit(int status)
{
	if (getpid() == test_pid) {
		fprintf(stderr, "FAIL: child code ran in the test process\n");
		_exit(1);
	}
	_exit(status);
}

#define _exit child_exit

/* for notify.c, a clock that a reverse lookup moves on by an hour, and
 * the name it finds, if any */
static time_t fake_now = 1781524800;
static const char *fake_host;

static time_t
fake_time(time_t *t)
{
	if (t != NULL)
		*t = fake_now;
	return fake_now;
}

static int
fake_getnameinfo(const struct sockaddr *sa, socklen_t salen, char *host,
    size_t hostlen, char *serv, size_t servlen, int flags)
{
	(void)sa; (void)salen; (void)serv; (void)servlen; (void)flags;
	fake_now += 3600;
	if (fake_host == NULL)
		return EAI_AGAIN;
	snprintf(host, hostlen, "%s", fake_host);
	return 0;
}

#define time(t) fake_time(t)
#define getnameinfo fake_getnameinfo
#include "../notify.c"
#undef time
#undef getnameinfo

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
	/* one more than allowed */
	for (i = 0; i <= NOTIFY_MAX_INFLIGHT; i++) {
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

/* A message and its newline are written at once, or those of children
 * that share stderr get in between. */
static int
test_log_line(void)
{
	char buf[64] = "";
	int s[2], err;

	ASSERT(socketpair(AF_UNIX, SOCK_DGRAM, 0, s) == 0, "socketpair");
	err = dup(STDERR_FILENO);
	ASSERT(err >= 0 && dup2(s[1], STDERR_FILENO) >= 0, "dup");
	log_err("a %s", "line");
	recv(s[0], buf, sizeof(buf) - 1, MSG_DONTWAIT);
	dup2(err, STDERR_FILENO);
	close(err);
	close(s[0]);
	close(s[1]);
	ASSERT(strcmp(buf, "a line\n") == 0, "a log line takes two writes");

	printf("  log line: ok\n");
	return 0;
}

static void
on_term(int sig)
{
	(void)sig;
}

/* A child stops with the daemon, whose handlers it does not keep and
 * whose stop signals are not left blocked in it, and it has its alarm. */
static int
test_child_signals(void)
{
	int p[2], ok = 0;

	fflush(stdout);
	ASSERT(pipe(p) == 0, "pipe");
	signal(SIGTERM, on_term);
	if (notify_fork() == 0) {
		struct sigaction sa;
		sigset_t mask;

		sigaction(SIGTERM, NULL, &sa);
		sigprocmask(SIG_BLOCK, NULL, &mask);
		ok = sa.sa_handler == SIG_DFL && alarm(0) > 0 &&
		    !sigismember(&mask, SIGTERM) &&
		    !sigismember(&mask, SIGINT);
		if (write(p[1], &ok, sizeof(ok)) < 0)
			_exit(1);
		_exit(0);
	}
	signal(SIGTERM, SIG_DFL);
	close(p[1]);
	ASSERT(read(p[0], &ok, sizeof(ok)) == sizeof(ok) && ok,
	    "a child would not stop, or not give up");
	close(p[0]);
	ASSERT(reap_all() == 0, "notification children not counted down");

	printf("  child signals: ok\n");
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
#define SM_MAIL "tmp/test_notify_mail"

/* Write a sendmail that runs the shell command cmd. */
static int
write_stub(const char *cmd)
{
	FILE *fp;

	mkdir("tmp", 0755);
	fp = fopen(SM_STUB, "w");
	if (fp == NULL)
		return -1;
	fprintf(fp, "#!/bin/sh\n%s\n", cmd);
	if (fclose(fp) != 0 || chmod(SM_STUB, 0755) != 0)
		return -1;
	cfg.sendmail = SM_STUB;
	cfg.mailto = "root";
	fflush(stdout);
	return 0;
}

/* Wait for a notification and read the mail that write_stub("cat > "
 * SM_MAIL) saved. Returns -1 if there is none. */
static int
read_mail(char *buf, size_t len)
{
	FILE *fp;
	size_t n;

	if (reap_all() < 0 || (fp = fopen(SM_MAIL, "r")) == NULL)
		return -1;
	n = fread(buf, 1, len - 1, fp);
	buf[n] = '\0';
	fclose(fp);
	unlink(SM_MAIL);
	return 0;
}

/* The subject of every mail, and its timestamp: the time of the event,
 * however long the reverse lookup takes. */
static int
test_mail_timestamp(void)
{
	static const char *const subject[] = {
		"new station 32.1.13.184 on eth0",
		"changed station 32.1.13.184 on eth0",
		"flip-flop 32.1.13.184 on eth0",
		"bogon 32.1.13.184 on eth0",
		"fragmented 2001:db8:: on eth0",
		"reappeared 32.1.13.184 on eth0",
		"address conflict storm 32.1.13.184 on eth0",
		"learned IPv6 prefix 2001:db8::/64 on eth0",
		"station moved 32.1.13.184 on eth1 -> 32.1.13.184 on eth0",
	};
	const uint8_t a[6] = { 0x02, 0, 0, 0, 0, 1 };
	const uint8_t b[6] = { 0x02, 0, 0, 0, 0, 2 };
	const uint8_t ip[16] = { 0x20, 0x01, 0x0d, 0xb8 };
	time_t before = fake_now - 60;

	unlink(SM_MAIL);
	ASSERT(write_stub("cat > " SM_MAIL) == 0, "cannot write the stub");
	for (int i = 0; i < 9; i++) {
		char want[160], stamp[128], mail[2048];

		switch (i) {
		case 0: notify_new(AF_INET, ip, a, "eth0"); break;
		case 1: notify_changed(AF_INET, ip, a, b, "eth0", before);
			break;
		case 2: notify_flipflop(AF_INET, ip, a, b, "eth0", before);
			break;
		case 3: notify_bogon(AF_INET, ip, a, "eth0"); break;
		case 4: notify_fragment(ip, ip, a, "eth0", 136, ip); break;
		case 5: notify_reappeared(AF_INET, ip, a, "eth0", before);
			break;
		case 6: notify_storm(AF_INET, ip, a, b, "eth0"); break;
		case 7: notify_ra_learned("eth0", ip, 64, ip, 1800); break;
		case 8: notify_moved(AF_INET, ip, "eth0", a, AF_INET, ip,
			"eth1");
			break;
		}
		ASSERT(read_mail(mail, sizeof(mail)) == 0,
		    "a notification sent no mail");
		format_timestamp(fake_now, stamp, sizeof(stamp));
		snprintf(want, sizeof(want), " timestamp: %s\n", stamp);
		if (strstr(mail, want) == NULL) {
			fprintf(stderr, "FAIL: no '%s' in\n%s", want, mail);
			return 1;
		}
		snprintf(want, sizeof(want), "\nSubject: neighbot: %s\n",
		    subject[i]);
		if (strstr(mail, want) == NULL) {
			fprintf(stderr, "FAIL: no '%s' in\n%s", want, mail);
			return 1;
		}
	}
	unlink(SM_STUB);

	printf("  mail subject and timestamp: ok\n");
	return 0;
}

/* One mail to the letter, with a name from the DNS that holds control
 * characters. */
static int
test_mail_text(void)
{
	static const char want[] =
	    "To: root\n"
	    "Subject: neighbot: changed station 192.0.2.7 on eth0\n"
	    "MIME-Version: 1.0\n"
	    "Content-Type: text/plain; charset=utf-8\n"
	    "Content-Transfer-Encoding: 8bit\n"
	    "\n"
	    "            hostname: a??.??[1mb\n"
	    "          ip address: 192.0.2.7\n"
	    "    ethernet address: 02:00:00:00:00:02\n"
	    "     ethernet vendor: <unknown>\n"
	    "old ethernet address: 02:00:00:00:00:01\n"
	    " old ethernet vendor: <unknown>\n"
	    "           timestamp: Monday, June 15, 2026 12:00:00 +0000\n"
	    "  previous timestamp: Monday, June 15, 2026 10:00:00 +0000\n"
	    "               delta: 2 hours\n";
	const uint8_t ip[4] = { 192, 0, 2, 7 };
	const uint8_t old[6] = { 0x02, 0, 0, 0, 0, 1 };
	const uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 2 };
	char mail[2048];

	ASSERT(write_stub("cat > " SM_MAIL) == 0, "cannot write the stub");
	fake_host = "a\r\n.\x9b\x1b[1mb";
	notify_changed(AF_INET, ip, mac, old, "eth0", fake_now - 7200);
	fake_host = NULL;
	ASSERT(read_mail(mail, sizeof(mail)) == 0,
	    "a notification sent no mail");
	unlink(SM_STUB);
	if (strcmp(mail, want) != 0) {
		fprintf(stderr, "FAIL: mail is\n%s\nnot\n%s", mail, want);
		return 1;
	}

	printf("  mail text: ok\n");
	return 0;
}

/* a report fails when its mail is not taken */
static int
test_report_status(void)
{
	static const struct {
		const char *cmd;
		int status;
	} t[] = {
		{ "cat > /dev/null", 0 },
		{ "cat > /dev/null; exit 3", -1 },
		{ "cat > /dev/null; kill -9 $$", -1 },
	};

	for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		FILE *fp;

		ASSERT(write_stub(t[i].cmd) == 0, "cannot write the stub");
		fp = notify_report_open("test");
		ASSERT(fp != NULL, "notify_report_open failed");
		ASSERT(notify_report_close(fp) == t[i].status,
		    "wrong status of a report");
	}
	unlink(SM_STUB);

	printf("  report status: ok\n");
	return 0;
}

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
	ASSERT(write_stub("cat > /dev/null\n"
	    "grep -e SigIgn /proc/self/status > " SM_OUT) == 0,
	    "cannot write the stub");
	unlink(SM_OUT);

	signal(SIGPIPE, SIG_IGN);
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
	test_pid = getpid();
	cfg.quiet = 1;
	log_init("test_notify", 0, 1);
	/* as reset_signals() does for the daemon: an ignored SIGCHLD
	 * would have the children reaped before notify_reap_children() */
	signal(SIGCHLD, SIG_DFL);

	printf("test_notify:\n");
	/* stop at the first failure: the children it leaves behind would
	 * keep the next test waiting */
	if (test_log_line() || test_format_delta() || test_format_timestamp() ||
	    test_child_count() || test_reap_at_cap() || test_child_signals() ||
	    test_timeout_logged() || test_mail_timestamp() ||
	    test_mail_text() || test_report_status() ||
	    test_sendmail_sigpipe())
		return 1;

	printf("test_notify: all tests passed\n");
	return 0;
}
