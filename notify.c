/*
 * Copyright (c) 2026 Renaud Allard <renaud@allard.it>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/socket.h>
#include <sys/wait.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#endif

#include "neighbot.h"
#include "db.h"
#include "log.h"
#include "notify.h"
#include "oui.h"

/*
 * Close every descriptor above stderr before exec'ing sendmail so the
 * child does not inherit pcap/BPF handles or the syslog socket. Prefer
 * the O(1) closefrom()/close_range() where available and fall back to a
 * portable loop.
 */
static void
close_inherited_fds(void)
{
#if defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__DragonFly__)
	closefrom(STDERR_FILENO + 1);
#else
#if defined(__linux__) && defined(SYS_close_range)
	if (syscall(SYS_close_range, (unsigned)STDERR_FILENO + 1,
	    ~0U, 0) == 0)
		return;
#endif
	long maxfd = sysconf(_SC_OPEN_MAX);

	if (maxfd <= 0)
		maxfd = 256;
	for (long i = STDERR_FILENO + 1; i < maxfd; i++)
		close((int)i);
#endif
}

/*
 * Number of notification children currently running. Each notify_*
 * call forks one child that does reverse DNS and runs sendmail. A
 * flood of events (e.g. spoofed in-subnet ARP) could otherwise spawn
 * children at packet rate, so refuse to fork past NOTIFY_MAX_INFLIGHT.
 * Their pids are kept, so that only they are counted when reaped.
 */
static pid_t notify_pids[NOTIFY_MAX_INFLIGHT];	/* 0 for a free slot */
static int notify_inflight;
static int notify_suppressed;

/* Fork a notification child. Returns 0 in the child, 1 in the parent,
 * and -1 if no child was started. */
static int
notify_fork(void)
{
	sigset_t stop, mask;
	pid_t pid;

	/* a child that ended since the main loop last reaped still holds
	 * its slot: reap before refusing */
	if (notify_inflight >= NOTIFY_MAX_INFLIGHT)
		notify_reap_children();
	if (notify_inflight >= NOTIFY_MAX_INFLIGHT) {
		if (!notify_suppressed) {
			notify_suppressed = 1;
			log_err("notify: %d notifications in flight, "
			    "suppressing new ones", notify_inflight);
		}
		return -1;
	}

	/* Hold the signals that stop the daemon across fork(): until the
	 * child gives them their default action, one would only run the
	 * daemon's handler in it, and the child would go on and mail. */
	sigemptyset(&stop);
	sigaddset(&stop, SIGTERM);
	sigaddset(&stop, SIGINT);
	sigprocmask(SIG_BLOCK, &stop, &mask);
	pid = fork();
	if (pid < 0) {
		log_err("notify: fork: %s", strerror(errno));
		sigprocmask(SIG_SETMASK, &mask, NULL);
		return -1;
	}
	if (pid > 0) {
		/* below the cap, so a slot is free */
		for (int i = 0; i < NOTIFY_MAX_INFLIGHT; i++) {
			if (notify_pids[i] == 0) {
				notify_pids[i] = pid;
				break;
			}
		}
		notify_inflight++;
		sigprocmask(SIG_SETMASK, &mask, NULL);
		return 1;
	}

	/* The child takes the default action on the signals that stop the
	 * daemon, so that stopping the service ends it too, even when the
	 * request came while they were held, but keeps its handlers for
	 * SIGHUP and SIGUSR1, which a reload with pkill also sends it,
	 * rather than lose its mail. It gives up on a stalled resolver or
	 * mailer instead of holding its slot for good. */
	signal(SIGTERM, SIG_DFL);
	signal(SIGINT, SIG_DFL);
	sigprocmask(SIG_SETMASK, &mask, NULL);
	alarm(NOTIFY_TIMEOUT);
	return 0;
}

/* Reap finished notification children (called from the main loop). Any
 * child is reaped, as neighbot may be PID 1 of a namespace, where orphans
 * such as a mailer's delivery process are handed to it, but only the
 * notification children are counted. */
void
notify_reap_children(void)
{
	pid_t pid;
	int status;

	while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
		for (int i = 0; i < NOTIFY_MAX_INFLIGHT; i++) {
			if (notify_pids[i] == pid) {
				notify_pids[i] = 0;
				notify_inflight--;
				/* its own alarm: it had no time to say so */
				if (WIFSIGNALED(status) &&
				    WTERMSIG(status) == SIGALRM)
					log_err("notify: a notification took "
					    "more than %d seconds, its mail "
					    "may be lost", NOTIFY_TIMEOUT);
				break;
			}
		}
	}
	/* clear suppression only well below the cap (hysteresis), so the
	 * suppress/resume pair is not logged at every event while the count
	 * stays at the cap; children that end quickly in a flood still give
	 * one pair each time the count drains */
	if (notify_inflight < NOTIFY_MAX_INFLIGHT / 2 && notify_suppressed) {
		notify_suppressed = 0;
		log_msg("notify: resuming notifications");
	}
}

/* This can take a minute or more when no name server answers: take the
 * time of the event before. */
static void
resolve_hostname(int af, const uint8_t *ip, char *host, size_t hostlen)
{
	struct sockaddr_storage ss;
	socklen_t sslen;

	memset(&ss, 0, sizeof(ss));

	if (af == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
		sin->sin_family = AF_INET;
		memcpy(&sin->sin_addr, ip, 4);
		sslen = sizeof(*sin);
	} else {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
		sin6->sin6_family = AF_INET6;
		memcpy(&sin6->sin6_addr, ip, 16);
		sslen = sizeof(*sin6);
	}

	if (getnameinfo((struct sockaddr *)&ss, sslen,
	                host, hostlen, NULL, 0, NI_NAMEREQD) != 0) {
		snprintf(host, hostlen, "<unknown>");
		return;
	}

	/* the PTR record is attacker-controlled; replace any control or
	 * non-ASCII byte so a crafted hostname cannot forge extra lines in
	 * the alert body or inject terminal escape sequences */
	for (unsigned char *p = (unsigned char *)host; *p; p++)
		if (*p < 0x20 || *p >= 0x7f)
			*p = '?';
}

void
format_timestamp(time_t t, char *buf, size_t len)
{
	struct tm tm;

	localtime_r(&t, &tm);
	strftime(buf, len, "%A, %B %d, %Y %H:%M:%S %z", &tm);
}

void
format_delta(time_t delta, char *buf, size_t len)
{
	long long d = (long long)delta;

	if (d < 0) {
		snprintf(buf, len, "0 seconds");
		return;
	}

	if (d < 60)
		snprintf(buf, len, "%lld second%s", d, d == 1 ? "" : "s");
	else if (d < 3600)
		snprintf(buf, len, "%lld minute%s", d / 60,
		    d / 60 == 1 ? "" : "s");
	else if (d < 86400)
		snprintf(buf, len, "%lld hour%s", d / 3600,
		    d / 3600 == 1 ? "" : "s");
	else
		snprintf(buf, len, "%lld day%s", d / 86400,
		    d / 86400 == 1 ? "" : "s");
}

static pid_t report_child;

FILE *
notify_report_open(const char *subject)
{
	int pfd[2];
	pid_t pid;
	FILE *fp;

	if (pipe(pfd) < 0) {
		log_err("notify: pipe: %s", strerror(errno));
		return NULL;
	}

	pid = fork();
	if (pid < 0) {
		log_err("notify: fork: %s", strerror(errno));
		close(pfd[0]);
		close(pfd[1]);
		return NULL;
	}

	if (pid == 0) {
		close(pfd[1]);
		if (dup2(pfd[0], STDIN_FILENO) < 0)
			_exit(127);
		if (pfd[0] != STDIN_FILENO)
			close(pfd[0]);

		close_inherited_fds();

		/* an ignored signal stays ignored across exec: give sendmail
		 * the default action on SIGPIPE, which neighbot ignores */
		signal(SIGPIPE, SIG_DFL);

		/* fork() drops a pending alarm but exec keeps one: end a
		 * sendmail that stalls, in report mode too, unless it
		 * catches SIGALRM itself */
		alarm(NOTIFY_TIMEOUT);
		execl(cfg.sendmail, "sendmail", "-t", (char *)NULL);
		_exit(127);
	}

	close(pfd[0]);
	fp = fdopen(pfd[1], "w");
	if (!fp) {
		log_err("notify: fdopen: %s", strerror(errno));
		close(pfd[1]);
		while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
			;
		return NULL;
	}

	report_child = pid;

	/* vendor names can hold UTF-8, which the content type declares,
	 * and RFC 2045 only gives it effect with a MIME-Version header */
	fprintf(fp, "To: %s\n", cfg.mailto);
	fprintf(fp, "Subject: %s\n", subject);
	fprintf(fp, "MIME-Version: 1.0\n");
	fprintf(fp, "Content-Type: text/plain; charset=utf-8\n");
	fprintf(fp, "Content-Transfer-Encoding: 8bit\n");
	fprintf(fp, "\n");
	return fp;
}

int
notify_report_close(FILE *fp)
{
	int status;

	fclose(fp);

	while (waitpid(report_child, &status, 0) < 0) {
		if (errno == EINTR)
			continue;
		log_err("notify: waitpid: %s", strerror(errno));
		return -1;
	}
	if (WIFSIGNALED(status)) {
		log_err("notify: sendmail killed by signal %d",
		    WTERMSIG(status));
		return -1;
	}
	if (WEXITSTATUS(status) != 0) {
		log_err("notify: sendmail exited with status %d",
		    WEXITSTATUS(status));
		return -1;
	}
	return 0;
}

/* Mail subject and body through sendmail. Runs in a notification child,
 * which has its own report_child. */
static void
send_mail(const char *subject, const char *body)
{
	FILE *fp = notify_report_open(subject);

	if (fp == NULL)
		return;
	fputs(body, fp);
	notify_report_close(fp);
}

void
notify_new(int af, const uint8_t *ip, const uint8_t *mac,
           const char *iface)
{
	if (notify_fork() != 0)
		return;

	char subject[256];
	char body[2048];
	char ipstr[INET6_ADDRSTRLEN];
	char macstr[18];
	char host[256];
	char timebuf[128];
	char other_ips[512];
	const char *vendor;
	size_t off;

	inet_ntop(af, ip, ipstr, sizeof(ipstr));
	format_mac(mac, macstr, sizeof(macstr));
	format_timestamp(time(NULL), timebuf, sizeof(timebuf));
	resolve_hostname(af, ip, host, sizeof(host));
	vendor = oui_lookup(mac);

	snprintf(subject, sizeof(subject),
	         "neighbot: new station %s on %s", ipstr, iface);
	off = snprintf(body, sizeof(body),
	         "          hostname: %s\n"
	         "        ip address: %s\n"
	         "  ethernet address: %s\n"
	         "   ethernet vendor: %s\n"
	         "         timestamp: %s\n",
	         host, ipstr, macstr,
	         vendor ? vendor : "<unknown>",
	         timebuf);

	if (off < sizeof(body) &&
	    db_other_ips(mac, af, ip, other_ips, sizeof(other_ips)) > 0)
		snprintf(body + off, sizeof(body) - off,
		         "     also known as: %s\n", other_ips);

	send_mail(subject, body);
	_exit(0);
}

static void
notify_mac_change(const char *label, int af, const uint8_t *ip,
                  const uint8_t *mac, const uint8_t *old_mac,
                  const char *iface, time_t prev_seen)
{
	if (notify_fork() != 0)
		return;

	char subject[256];
	char body[2048];
	char ipstr[INET6_ADDRSTRLEN];
	char macstr[18], oldmacstr[18];
	char host[256];
	char timebuf[128], prevbuf[128], deltabuf[64];
	char other_ips[512];
	const char *vendor, *old_vendor;
	time_t now = time(NULL);
	size_t off;

	inet_ntop(af, ip, ipstr, sizeof(ipstr));
	format_mac(mac, macstr, sizeof(macstr));
	format_mac(old_mac, oldmacstr, sizeof(oldmacstr));
	resolve_hostname(af, ip, host, sizeof(host));
	format_timestamp(now, timebuf, sizeof(timebuf));
	format_timestamp(prev_seen, prevbuf, sizeof(prevbuf));
	format_delta(now - prev_seen, deltabuf, sizeof(deltabuf));
	vendor = oui_lookup(mac);
	old_vendor = oui_lookup(old_mac);

	snprintf(subject, sizeof(subject),
	         "neighbot: %s %s on %s", label, ipstr, iface);
	off = snprintf(body, sizeof(body),
	         "            hostname: %s\n"
	         "          ip address: %s\n"
	         "    ethernet address: %s\n"
	         "     ethernet vendor: %s\n"
	         "old ethernet address: %s\n"
	         " old ethernet vendor: %s\n"
	         "           timestamp: %s\n"
	         "  previous timestamp: %s\n"
	         "               delta: %s\n",
	         host, ipstr, macstr,
	         vendor ? vendor : "<unknown>",
	         oldmacstr,
	         old_vendor ? old_vendor : "<unknown>",
	         timebuf, prevbuf, deltabuf);

	if (off < sizeof(body) &&
	    db_other_ips(mac, af, ip, other_ips, sizeof(other_ips)) > 0)
		snprintf(body + off, sizeof(body) - off,
		         "       also known as: %s\n", other_ips);

	send_mail(subject, body);
	_exit(0);
}

void
notify_changed(int af, const uint8_t *ip, const uint8_t *mac,
               const uint8_t *old_mac, const char *iface,
               time_t prev_seen)
{
	notify_mac_change("changed station", af, ip, mac, old_mac,
	    iface, prev_seen);
}

void
notify_flipflop(int af, const uint8_t *ip, const uint8_t *mac,
                const uint8_t *old_mac, const char *iface,
                time_t prev_seen)
{
	notify_mac_change("flip-flop", af, ip, mac, old_mac,
	    iface, prev_seen);
}

void
notify_bogon(int af, const uint8_t *ip, const uint8_t *mac,
             const char *iface)
{
	if (notify_fork() != 0)
		return;

	char subject[256];
	char body[2048];
	char ipstr[INET6_ADDRSTRLEN];
	char macstr[18];
	char host[256];
	char timebuf[128];
	const char *vendor;

	inet_ntop(af, ip, ipstr, sizeof(ipstr));
	format_mac(mac, macstr, sizeof(macstr));
	format_timestamp(time(NULL), timebuf, sizeof(timebuf));
	resolve_hostname(af, ip, host, sizeof(host));
	vendor = oui_lookup(mac);

	snprintf(subject, sizeof(subject),
	         "neighbot: bogon %s on %s", ipstr, iface);
	snprintf(body, sizeof(body),
	         "          hostname: %s\n"
	         "        ip address: %s\n"
	         "  ethernet address: %s\n"
	         "   ethernet vendor: %s\n"
	         "         interface: %s\n"
	         "         timestamp: %s\n"
	         "\n"
	         "This IP is not in any local subnet configured on %s.\n"
	         "This may indicate ARP/NDP spoofing.\n",
	         host, ipstr, macstr,
	         vendor ? vendor : "<unknown>",
	         iface, timebuf, iface);

	send_mail(subject, body);
	_exit(0);
}

void
notify_fragment(const uint8_t *src, const uint8_t *dst, const uint8_t *mac,
                const char *iface, int type, const uint8_t *target)
{
	static const char *const names[] = {
		"Router Solicitation", "Router Advertisement",
		"Neighbor Solicitation", "Neighbor Advertisement", "Redirect"
	};

	if (notify_fork() != 0)
		return;

	char subject[256];
	char body[2048];
	char srcstr[INET6_ADDRSTRLEN], dststr[INET6_ADDRSTRLEN];
	char tgtstr[INET6_ADDRSTRLEN];
	char message[128];
	char macstr[18];
	char host[256];
	char timebuf[128];
	const char *vendor;

	inet_ntop(AF_INET6, src, srcstr, sizeof(srcstr));
	inet_ntop(AF_INET6, dst, dststr, sizeof(dststr));
	format_mac(mac, macstr, sizeof(macstr));
	format_timestamp(time(NULL), timebuf, sizeof(timebuf));
	resolve_hostname(AF_INET6, src, host, sizeof(host));
	vendor = oui_lookup(mac);

	if (type >= 133 && type <= 137 && target != NULL) {
		inet_ntop(AF_INET6, target, tgtstr, sizeof(tgtstr));
		snprintf(message, sizeof(message), "%s for %s",
		    names[type - 133], tgtstr);
	} else if (type >= 133 && type <= 137)
		snprintf(message, sizeof(message), "%s", names[type - 133]);
	else
		snprintf(message, sizeof(message),
		    "unknown, its headers go on in the next fragment");

	snprintf(subject, sizeof(subject),
	         "neighbot: fragmented %s on %s", srcstr, iface);
	snprintf(body, sizeof(body),
	         "          hostname: %s\n"
	         "        ip address: %s\n"
	         "  ethernet address: %s\n"
	         "   ethernet vendor: %s\n"
	         "       destination: %s\n"
	         "           message: %s\n"
	         "         interface: %s\n"
	         "         timestamp: %s\n"
	         "\n"
	         "This packet was sent in IPv6 fragments. RFC 6980 forbids\n"
	         "fragmenting Neighbor Discovery: Linux, FreeBSD and macOS\n"
	         "drop such messages, but OpenBSD and NetBSD reassemble them\n"
	         "and act on them. This may indicate NDP spoofing.\n",
	         host, srcstr, macstr,
	         vendor ? vendor : "<unknown>",
	         dststr, message, iface, timebuf);

	send_mail(subject, body);
	_exit(0);
}

void
notify_reappeared(int af, const uint8_t *ip, const uint8_t *mac,
                  const char *iface, time_t prev_seen)
{
	if (notify_fork() != 0)
		return;

	char subject[256];
	char body[2048];
	char ipstr[INET6_ADDRSTRLEN];
	char macstr[18];
	char host[256];
	char timebuf[128], prevbuf[128], deltabuf[64];
	char other_ips[512];
	const char *vendor;
	time_t now = time(NULL);
	size_t off;

	inet_ntop(af, ip, ipstr, sizeof(ipstr));
	format_mac(mac, macstr, sizeof(macstr));
	resolve_hostname(af, ip, host, sizeof(host));
	format_timestamp(now, timebuf, sizeof(timebuf));
	format_timestamp(prev_seen, prevbuf, sizeof(prevbuf));
	format_delta(now - prev_seen, deltabuf, sizeof(deltabuf));
	vendor = oui_lookup(mac);

	snprintf(subject, sizeof(subject),
	         "neighbot: reappeared %s on %s", ipstr, iface);
	off = snprintf(body, sizeof(body),
	         "          hostname: %s\n"
	         "        ip address: %s\n"
	         "  ethernet address: %s\n"
	         "   ethernet vendor: %s\n"
	         "         timestamp: %s\n"
	         "         last seen: %s\n"
	         "     inactive for: %s\n",
	         host, ipstr, macstr,
	         vendor ? vendor : "<unknown>",
	         timebuf, prevbuf, deltabuf);

	if (off < sizeof(body) &&
	    db_other_ips(mac, af, ip, other_ips, sizeof(other_ips)) > 0)
		snprintf(body + off, sizeof(body) - off,
		         "     also known as: %s\n", other_ips);

	send_mail(subject, body);
	_exit(0);
}

/* Returns 1 if the alert was handed to a child, 0 if it was dropped. */
int
notify_storm(int af, const uint8_t *ip, const uint8_t *mac_a,
             const uint8_t *mac_b, const char *iface)
{
	int r = notify_fork();

	if (r != 0)
		return r > 0;

	char subject[256];
	char body[2048];
	char ipstr[INET6_ADDRSTRLEN];
	char macstr_a[18], macstr_b[18];
	char host[256];
	char timebuf[128];
	const char *vendor_a, *vendor_b;

	inet_ntop(af, ip, ipstr, sizeof(ipstr));
	format_mac(mac_a, macstr_a, sizeof(macstr_a));
	format_mac(mac_b, macstr_b, sizeof(macstr_b));
	format_timestamp(time(NULL), timebuf, sizeof(timebuf));
	resolve_hostname(af, ip, host, sizeof(host));
	vendor_a = oui_lookup(mac_a);
	vendor_b = oui_lookup(mac_b);

	snprintf(subject, sizeof(subject),
	    "neighbot: address conflict storm %s on %s", ipstr, iface);
	snprintf(body, sizeof(body),
	    "An address conflict storm has been detected.\n"
	    "Several devices are claiming the same IP address,\n"
	    "generating a flood of changed or flip-flop events.\n"
	    "\n"
	    "Further changed and flip-flop notifications for this IP\n"
	    "will be suppressed until the conflict is resolved.\n"
	    "\n"
	    "            hostname: %s\n"
	    "          ip address: %s\n"
	    "           interface: %s\n"
	    "           timestamp: %s\n"
	    "\n"
	    "  device A (latest):\n"
	    "    ethernet address: %s\n"
	    "     ethernet vendor: %s\n"
	    "\n"
	    "  device B (previous):\n"
	    "    ethernet address: %s\n"
	    "     ethernet vendor: %s\n",
	    host, ipstr, iface, timebuf,
	    macstr_a, vendor_a ? vendor_a : "<unknown>",
	    macstr_b, vendor_b ? vendor_b : "<unknown>");

	send_mail(subject, body);
	_exit(0);
}

void
notify_ra_learned(const char *iface, const uint8_t *prefix, int prefix_len,
                  const uint8_t *router, uint32_t lifetime)
{
	if (notify_fork() != 0)
		return;

	char subject[256];
	char body[2048];
	char pfxstr[INET6_ADDRSTRLEN];
	char rtrstr[INET6_ADDRSTRLEN];
	char timebuf[128];

	inet_ntop(AF_INET6, prefix, pfxstr, sizeof(pfxstr));
	inet_ntop(AF_INET6, router, rtrstr, sizeof(rtrstr));
	format_timestamp(time(NULL), timebuf, sizeof(timebuf));

	snprintf(subject, sizeof(subject),
	    "neighbot: learned IPv6 prefix %s/%d on %s",
	    pfxstr, prefix_len, iface);
	snprintf(body, sizeof(body),
	    "A Router Advertisement announced a new on-link IPv6 prefix.\n"
	    "Further addresses in this prefix will no longer be reported\n"
	    "as bogons on this interface.\n"
	    "\n"
	    "         interface: %s\n"
	    "            prefix: %s/%d\n"
	    "            router: %s\n"
	    "    valid lifetime: %u seconds\n"
	    "         timestamp: %s\n"
	    "\n"
	    "If this prefix was not expected, a rogue Router Advertisement\n"
	    "may have been sent on this network.\n",
	    iface, pfxstr, prefix_len, rtrstr,
	    (unsigned)lifetime, timebuf);

	send_mail(subject, body);
	_exit(0);
}

void
notify_moved(int new_af, const uint8_t *new_ip, const char *new_iface,
             const uint8_t *mac, int old_af, const uint8_t *old_ip,
             const char *old_iface)
{
	if (notify_fork() != 0)
		return;

	char subject[256];
	char body[2048];
	char newstr[INET6_ADDRSTRLEN];
	char oldstr[INET6_ADDRSTRLEN];
	char macstr[18];
	char newhost[256], oldhost[256];
	char timebuf[128];
	char oldif[64] = "";
	const char *vendor;
	int other = strcmp(old_iface, new_iface) != 0;

	inet_ntop(new_af, new_ip, newstr, sizeof(newstr));
	inet_ntop(old_af, old_ip, oldstr, sizeof(oldstr));
	format_mac(mac, macstr, sizeof(macstr));
	format_timestamp(time(NULL), timebuf, sizeof(timebuf));
	resolve_hostname(new_af, new_ip, newhost, sizeof(newhost));
	resolve_hostname(old_af, old_ip, oldhost, sizeof(oldhost));
	vendor = oui_lookup(mac);

	if (other) {
		snprintf(subject, sizeof(subject),
		    "neighbot: station moved %s on %s -> %s on %s",
		    oldstr, old_iface, newstr, new_iface);
		snprintf(oldif, sizeof(oldif), "     old interface: %s\n",
		    old_iface);
	} else
		snprintf(subject, sizeof(subject),
		    "neighbot: station moved %s -> %s on %s",
		    oldstr, newstr, new_iface);

	snprintf(body, sizeof(body),
	    "  ethernet address: %s\n"
	    "   ethernet vendor: %s\n"
	    "    old ip address: %s\n"
	    "      old hostname: %s\n"
	    "%s"
	    "    new ip address: %s\n"
	    "      new hostname: %s\n"
	    "         interface: %s\n"
	    "         timestamp: %s\n",
	    macstr,
	    vendor ? vendor : "<unknown>",
	    oldstr, oldhost, oldif,
	    newstr, newhost,
	    new_iface, timebuf);

	send_mail(subject, body);
	_exit(0);
}
