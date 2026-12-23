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

#include <sys/stat.h>
#include <sys/wait.h>
#include <net/if.h>
#if defined(__NetBSD__)
#include <sys/ioctl.h>
#include <net/bpf.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "neighbot.h"
#include "capture.h"
#include "db.h"
#include "log.h"
#include "notify.h"
#include "oui.h"
#include "parse.h"
#include "probe.h"

/*
 * Frames read from a handle at each turn of the main loop. In immediate
 * mode libpcap on Linux reads its ring until it is empty, so under a
 * flood one call would never return and nothing else would run: reaping
 * the notification children, stopping, saving, or reading the other
 * interfaces. On the BSDs a call returns after one buffer, and a smaller
 * count would leave frames in it until the next wakeup.
 */
#if defined(__linux__)
#define DISPATCH_MAX 256
#else
#define DISPATCH_MAX (-1)
#endif

struct config cfg = {
	.daemonize = 0,
	.quiet     = 0,
	.probe     = 1,
	.dbfile    = NULL,
	.iface     = NULL,
	.mailto    = NULL,
	.sendmail  = NULL,
	.user      = NULL,
};

volatile sig_atomic_t quit;
volatile sig_atomic_t save;
static volatile sig_atomic_t dump_probes;
static volatile sig_atomic_t storm_clear;
static volatile sig_atomic_t refresh_addrs;

static void
sig_handler(int sig)
{
	if (sig == SIGTERM || sig == SIGINT)
		quit = 1;
	else if (sig == SIGHUP) {
		save = 1;
		storm_clear = 1;
		refresh_addrs = 1;
	}
	else if (sig == SIGUSR1)
		dump_probes = 1;
}

static void
usage(void)
{
	fprintf(stderr,
	    "usage: neighbot [-B seconds] [-d] [-e days] [-f dbfile] "
	    "[-i iface] [-m mailto] [-o ouifile] [-p] [-q] [-r] "
	    "[-s sendmail] [-u user] [-V]\n");
	exit(1);
}

/* The OUI file given with -o, else the default one if it can be read,
 * else the file of the OpenBSD mac-vendor package: either may be there,
 * and neither is needed. */
static void
load_oui(void)
{
	if (cfg.oui_explicit)
		oui_load(cfg.ouifile, 1);
	else if (access(DEFAULT_OUIFILE, R_OK) != 0 &&
	    access(OPENBSD_OUIFILE, R_OK) == 0)
		oui_load(OPENBSD_OUIFILE, 0);
	else
		oui_load(DEFAULT_OUIFILE, 0);
}

static void
cleanup(struct iface *ifaces, int nifaces)
{
	if (nifaces > 0)
		capture_close_all(ifaces, nifaces);
	db_free();
	oui_free();
}

/*
 * Ensure fds 0, 1 and 2 are open before anything else is opened, so a
 * descriptor allocated later (a pcap handle, a pipe) cannot land on a
 * standard fd number and then be clobbered by daemon()'s /dev/null
 * redirect or closed by a child's dup2 cleanup. Returns whether stdout
 * was closed, which a report printed there then fails on.
 */
static int
sanitise_stdfd(void)
{
	int closed = 0;

	for (int fd = 0; fd <= 2; fd++) {
		int n;

		if (fcntl(fd, F_GETFD) != -1 || errno != EBADF)
			continue;
		if (fd == STDOUT_FILENO)
			closed = 1;
		n = open("/dev/null", O_RDWR);
		if (n < 0)
			break;
		if (n != fd) {
			(void)dup2(n, fd);
			close(n);
		}
	}
	return closed;
}

/*
 * Whether a monitored interface has gone away although reading it reports
 * nothing. Its name no longer leads to its index once it is deleted or
 * renamed: Linux, when it is renamed while up, and FreeBSD keep capturing
 * it, but neighbot finds its addresses by name, so it would go on without
 * them. NetBSD's BPF also returns no error and never POLLHUP once the
 * interface is detached, but BIOCGDLT then fails.
 */
static int
iface_gone(const struct iface *ifp)
{
	unsigned index;
#if defined(__NetBSD__)
	u_int dlt;

	if (ioctl(ifp->fd, BIOCGDLT, &dlt) < 0 && errno == EINVAL)
		return 1;
#endif
	/* a lookup that fails for another reason, as with no descriptor
	 * left for its socket, says nothing about the interface */
	errno = 0;
	index = if_nametoindex(ifp->name);
	if (index == 0)
		return errno == ENXIO || errno == ENODEV;
	return index != ifp->index;
}

/*
 * Give SIGCHLD and SIGALRM their default action and unblock them,
 * whatever the parent left, as the mask and ignored signals survive
 * exec: an ignored SIGCHLD makes Linux reap the children itself, so
 * waitpid() fails and notification children are never counted as done,
 * and a blocked or ignored SIGALRM keeps the alarm from ending a stalled
 * child. Children and the sendmail they run inherit this. An alarm left
 * armed, or already pending, when neighbot starts with SIGALRM ignored or
 * blocked is dropped first, as it would end neighbot; with SIGALRM at its
 * default action an alarm is the launcher's own time limit, and is kept.
 * The signals the daemon handles are unblocked once it handles them.
 */
static void
reset_signals(void)
{
	struct sigaction osa;
	sigset_t set;

	sigprocmask(SIG_BLOCK, NULL, &set);
	if (sigaction(SIGALRM, NULL, &osa) == 0 &&
	    (osa.sa_handler == SIG_IGN || sigismember(&set, SIGALRM))) {
		/* cancel it before ignoring the signal, which drops one
		 * already pending: Linux keeps a blocked signal pending
		 * even when ignored, so one that fired in between would
		 * survive */
		alarm(0);
		signal(SIGALRM, SIG_IGN);
	}
	signal(SIGALRM, SIG_DFL);
	signal(SIGCHLD, SIG_DFL);
	sigemptyset(&set);
	sigaddset(&set, SIGALRM);
	sigaddset(&set, SIGCHLD);
	sigprocmask(SIG_UNBLOCK, &set, NULL);
}

int
main(int argc, char *argv[])
{
	struct iface ifaces[MAX_IFACES];
	struct pollfd pfds[MAX_IFACES];
	int nifaces = 0, ch, stdout_closed;

	stdout_closed = sanitise_stdfd();
	reset_signals();

	cfg.dbfile         = DEFAULT_DBFILE;
	cfg.ouifile        = DEFAULT_OUIFILE;
	cfg.sendmail       = DEFAULT_SENDMAIL;
	cfg.user           = DEFAULT_USER;
	cfg.bogon_cooldown = DEFAULT_BOGON_COOLDOWN;

	while ((ch = getopt(argc, argv, "B:de:f:i:m:o:pqrs:u:V")) != -1) {
		switch (ch) {
		case 'B': {
			char *end;
			long val;

			errno = 0;
			val = strtol(optarg, &end, 10);
			if (end == optarg || *end != '\0' || errno != 0 ||
			    val < 0 || val > INT_MAX) {
				fprintf(stderr, "invalid bogon cooldown\n");
				return 1;
			}
			cfg.bogon_cooldown = (int)val;
			break;
		}
		case 'd':
			cfg.daemonize = 1;
			break;
		case 'e': {
			char *end;
			long val;

			errno = 0;
			val = strtol(optarg, &end, 10);
			if (end == optarg || *end != '\0' || errno != 0 ||
			    val < 0 || val > INT_MAX / 86400) {
				fprintf(stderr, "invalid expire days\n");
				return 1;
			}
			cfg.expire_secs = (int)val * 86400;
			break;
		}
		case 'f':
			/* an empty path would save through ".tmp" in the
			 * current directory */
			if (optarg[0] == '\0') {
				fprintf(stderr, "invalid database file\n");
				return 1;
			}
			cfg.dbfile = optarg;
			break;
		case 'i':
			cfg.iface = optarg;
			break;
		case 'm':
			if (optarg[0] == '\0' || strchr(optarg, '\n') ||
			    strchr(optarg, '\r')) {
				fprintf(stderr, "invalid mailto address\n");
				return 1;
			}
			cfg.mailto = optarg;
			break;
		case 'o':
			if (optarg[0] == '\0') {
				fprintf(stderr, "invalid OUI file\n");
				return 1;
			}
			cfg.ouifile = optarg;
			cfg.oui_explicit = 1;
			break;
		case 'p':
			cfg.probe = 0;
			break;
		case 'q':
			cfg.quiet = 1;
			break;
		case 'r':
			cfg.report = 1;
			break;
		case 's':
			cfg.sendmail = optarg;
			break;
		case 'u':
			cfg.user = optarg;
			break;
		case 'V':
			printf("neighbot %s\n", NEIGHBOT_VERSION);
			return 0;
		default:
			usage();
		}
	}

	if (optind != argc)
		usage();

	if (cfg.report) {
		log_errors_only();
		db_init();
		if (db_load(cfg.dbfile) < 0) {
			db_free();
			return 1;
		}
		load_oui();

#ifdef __OpenBSD__
		tzset();
		if (pledge(!cfg.quiet && cfg.mailto ?
		    "stdio proc exec" : "stdio", NULL) == -1) {
			log_err("pledge: %s", strerror(errno));
			db_free();
			oui_free();
			return 1;
		}
#endif
		int rc = 0;

		if (!cfg.quiet && cfg.mailto) {
			signal(SIGPIPE, SIG_IGN);
			FILE *fp = notify_report_open(
			    "neighbot: database report");
			if (fp) {
				db_report(fp);
				if (notify_report_close(fp) != 0)
					rc = 1;
			} else {
				rc = 1;
			}
		} else if (stdout_closed) {
			log_err("report: stdout is closed");
			rc = 1;
		} else {
			db_report(stdout);
			if (fflush(stdout) != 0 || ferror(stdout)) {
				log_err("report: write error");
				rc = 1;
			}
		}
		db_free();
		oui_free();
		return rc;
	}

	if (!cfg.mailto)
		cfg.mailto = DEFAULT_MAILTO;

	/* with -d, errors before daemon() also go to the terminal */
	log_init("neighbot", cfg.daemonize, 1);

	/* signals */
	struct sigaction sa;
	sigset_t handled;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sig_handler;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGUSR1, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	/* a launcher may have left them blocked, which would keep the
	 * daemon from stopping; one already pending goes to the handler */
	sigemptyset(&handled);
	sigaddset(&handled, SIGTERM);
	sigaddset(&handled, SIGINT);
	sigaddset(&handled, SIGHUP);
	sigaddset(&handled, SIGUSR1);
	sigprocmask(SIG_UNBLOCK, &handled, NULL);

	/* resolve the run user before daemon() so a bad -u fails in the
	 * foreground with a non-zero exit status */
	struct passwd *pw = getpwnam(cfg.user);
	if (!pw) {
		log_err("unknown user: %s", cfg.user);
		return 1;
	}
	uid_t run_uid = pw->pw_uid;
	gid_t run_gid = pw->pw_gid;

	/* refuse to run on a database that exists but cannot be read in
	 * full, since the first save would replace it with what was read */
	db_init();
	if (db_load(cfg.dbfile) < 0) {
		db_free();
		return 1;
	}
	load_oui();

	nifaces = capture_open_all(ifaces, MAX_IFACES);
	if (nifaces <= 0) {
		log_err("no usable interfaces found");
		cleanup(ifaces, nifaces);
		return 1;
	}

	if (cfg.daemonize) {
		if (daemon(1, 0) < 0) {
			log_err("daemon: %s", strerror(errno));
			cleanup(ifaces, nifaces);
			return 1;
		}
		/* stderr now goes to /dev/null: log to syslog only */
		log_init("neighbot", 1, 0);
	}

	/* drop privileges */
	{
		/* Fix ownership and permissions on the DB directory only when
		 * it is the default one. A directory named with -f may be
		 * shared (/tmp, /etc, the current directory), and handing it
		 * to the run user would open it to that user. */
		char dbdir[PATH_MAX];
		dbdir_from_path(cfg.dbfile, dbdir, sizeof(dbdir));

		if (strcmp(dbdir, DEFAULT_DBDIR) == 0) {
			if (chown(dbdir, run_uid, run_gid) < 0)
				log_err("chown %s: %s", dbdir,
				    strerror(errno));
			if (chmod(dbdir, 0750) < 0)
				log_err("chmod %s: %s", dbdir,
				    strerror(errno));
		}

		/* The DB file itself is not chowned: db_save() replaces it
		 * with a new file created by the run user, and that user can
		 * plant a hardlink to any file in its own directory, which a
		 * root fchown here would then hand over. */

		if (setgroups(1, &run_gid) < 0) {
			log_err("setgroups: %s", strerror(errno));
			cleanup(ifaces, nifaces);
			return 1;
		}
		if (setgid(run_gid) < 0) {
			log_err("setgid: %s", strerror(errno));
			cleanup(ifaces, nifaces);
			return 1;
		}
		if (setuid(run_uid) < 0) {
			log_err("setuid: %s", strerror(errno));
			cleanup(ifaces, nifaces);
			return 1;
		}

		log_msg("dropped privileges to %s", cfg.user);
	}

	log_msg("neighbot %s started, monitoring %d interface(s)",
	        NEIGHBOT_VERSION, nifaces);
	log_msg("active probing %s", cfg.probe ? "enabled" : "disabled");
	if (cfg.expire_secs > 0)
		log_msg("idle expiration enabled (%d days)",
		    cfg.expire_secs / 86400);

	/* build pollfd array */
	for (int i = 0; i < nifaces; i++) {
		pfds[i].fd = ifaces[i].fd;
		pfds[i].events = POLLIN;
	}

#ifdef __OpenBSD__
	/* prime timezone cache before pledge */
	tzset();

	if (cfg.quiet) {
		char dbdir[PATH_MAX];
		dbdir_from_path(cfg.dbfile, dbdir, sizeof(dbdir));

		if (unveil(dbdir, "rwc") == -1)
			log_err("unveil %s: %s", dbdir, strerror(errno));
		else if (unveil(NULL, NULL) == -1)
			log_err("unveil: %s", strerror(errno));
	}

	/* route: getifaddrs() for the periodic address refresh */
	if (pledge(cfg.quiet ? "stdio rpath wpath cpath route" :
	    "stdio rpath wpath cpath route proc exec dns", NULL) == -1) {
		log_err("pledge: %s", strerror(errno));
		cleanup(ifaces, nifaces);
		return 1;
	}
#endif

	time_t last_expire = time(NULL);
	time_t last_save = time(NULL);
	time_t last_refresh = time(NULL);
	time_t last_tick = 0;
	int active = nifaces;
	int failed = 0;

	while (!quit) {
		int ret = poll(pfds, nifaces, POLL_TIMEOUT_MS);

		if (ret < 0) {
			if (errno == EINTR)
				goto check_signals;
			log_err("poll: %s", strerror(errno));
			failed = 1;
			break;
		}

		/* Read the handles poll() reports. Once a second, also check
		 * that each interface is still there. On Linux a link going
		 * down is reported once as POLLERR (ENETDOWN) and the socket
		 * works again when the link comes back, so a removal later
		 * raises no further event; a rename raises none at all, nor
		 * does a removal on NetBSD (see iface_gone()). */
		time_t tick = time(NULL);
		int recheck = (tick != last_tick);

		last_tick = tick;
		for (int i = 0; i < nifaces; i++) {
			short rev = pfds[i].revents;
			int gone = 0;

			if (pfds[i].fd < 0)
				continue;
			if (rev & (POLLIN | POLLHUP | POLLERR)) {
				if (pcap_dispatch(ifaces[i].handle,
				    DISPATCH_MAX, parse_packet,
				    (u_char *)ifaces[i].name) == PCAP_ERROR) {
					log_err("pcap_dispatch(%s): %s",
					    ifaces[i].name,
					    pcap_geterr(ifaces[i].handle));
					gone = 1;
				} else if (rev & POLLHUP)
					gone = 1;
			}
			if (!gone && recheck)
				gone = iface_gone(&ifaces[i]);
			if (!gone)
				continue;

			log_err("interface %s is gone", ifaces[i].name);
			pcap_close(ifaces[i].handle);
			ifaces[i].handle = NULL;
			ifaces[i].fd = -1;
			pfds[i].fd = -1;
			active--;
			/* its addresses are no longer those of a monitored
			 * interface, nor those of another that takes its name:
			 * forget its learned prefixes, and re-read the others */
			capture_forget_learned(ifaces[i].name);
			ifaces[i].name[0] = '\0';
			refresh_addrs = 1;
		}

		/* A handle cannot be reopened after the privilege drop. When
		 * the interface named with -i, or the last one, is gone, exit
		 * with an error so a supervisor restarts the daemon, which
		 * picks it up again if it comes back. Other interfaces that
		 * come and go (VM and container interfaces) are only dropped,
		 * so they do not restart the daemon each time. */
		if (active <= 0) {
			log_err("no monitored interface left, exiting");
			failed = 1;
			break;
		}

check_signals:
		/* reap notification children */
		notify_reap_children();
		if (cfg.probe)
			probe_tick(ifaces, nifaces);
		if (dump_probes) {
			dump_probes = 0;
			probe_dump();
		}
		if (storm_clear) {
			storm_clear = 0;
			storm_reset();
			log_msg("storm suppression cleared");
		}
		{
			time_t now = time(NULL);

			if (refresh_addrs || now < last_refresh ||
			    now - last_refresh >= ADDR_REFRESH_INTERVAL) {
				refresh_addrs = 0;
				capture_refresh_addrs(ifaces, nifaces);
				last_refresh = now;
			}

			/* The sweep runs as soon as it is due, so being an
			 * interval late means the wall clock jumped forward:
			 * NTP setting the clock of a board without RTC after
			 * the start, or a resume from suspend. Stations seen
			 * before the jump would look idle for all of it, so
			 * restart the interval and give them time to be seen
			 * again instead of sweeping now. Save even so: on a
			 * host suspended after less than an hour of use each
			 * time, the sweep never comes. */
			if (now - last_expire >= 2 * EXPIRE_CHECK_INTERVAL) {
				last_expire = now;
				if (db_dirty())
					save = 1;
			}

			/* the now < last_expire guard runs the sweep and
			 * resets the timer after a backward wall-clock step,
			 * instead of freezing it until real time catches up */
			if (now < last_expire ||
			    now - last_expire >= EXPIRE_CHECK_INTERVAL) {
				int n = db_expire_temp(TEMP_IDLE_EXPIRE);

				if (n > 0)
					log_msg("expired %d stale "
					    "temporary IPv6 address%s",
					    n, n == 1 ? "" : "es");
				if (cfg.expire_secs > 0) {
					n = db_expire(cfg.expire_secs);
					if (n > 0)
						log_msg("expired %d idle "
						    "entr%s", n,
						    n == 1 ? "y" : "ies");
				}
				/* last seen times change without any event, so
				 * write them out at least once an interval: the
				 * file is what a report shows, and what is left
				 * after a crash */
				if (db_dirty())
					save = 1;
				last_expire = now;
			}

			/* Debounce db_save so an on-link flip-flop or
			 * new-address flood cannot force a full fsync'd
			 * rewrite every loop iteration; bursts coalesce into
			 * one save per interval. A clean shutdown saves
			 * unconditionally below, so a save is left to it once
			 * quit is set. The now < last_save guard keeps a
			 * backward clock step from starving the save. */
			if (save && !quit && (now < last_save ||
			    now - last_save >= SAVE_MIN_INTERVAL)) {
				save = 0;
				/* on an error, try again after the pause */
				if (db_save(cfg.dbfile) < 0)
					save = 1;
				/* the pause starts at the end of the save, or
				 * there is none on a disk slower than it */
				last_save = time(NULL);
			}
		}
	}

	log_msg("shutting down");
	db_save(cfg.dbfile);
	cleanup(ifaces, nifaces);
	return failed;
}
