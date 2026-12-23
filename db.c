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

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "neighbot.h"
#include "db.h"
#include "log.h"
#include "oui.h"

static struct entry *buckets[HT_BUCKETS];
static struct entry *mac_buckets[HT_BUCKETS];
static unsigned     entry_count;
static int          limit_warned;
static int          mac_cap_warned;
static int          dirty;          /* changed since the last save */

/* Random per-process seed for both hash indices. The IP and MAC bytes fed
 * to the hashes are attacker-controlled, so a fixed seed would let an
 * on-link attacker precompute colliding keys and degrade a bucket chain to
 * O(entries). The seed alone does not prevent that: the low bits of the
 * hash depend only on the low bits of the seed and of each byte, so with a
 * power of two for HT_BUCKETS, keys that differ in high bits only share a
 * few buckets whatever the seed is. Modulo a prime all its bits count. */
static uint32_t     hash_seed = 2166136261u;

static uint32_t
fnv1a(uint32_t h, const void *data, size_t len)
{
	const uint8_t *p = data;

	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 16777619u;
	}
	return h;
}

/*
 * Entries are keyed by (interface, address family, IP). The interface is
 * part of the identity because the same address (e.g. a link-local
 * fe80::1 gateway) can legitimately exist with different MACs on two
 * monitored links, and must not collide into a single flip-flopping entry.
 */
static unsigned
hash_key(const char *iface, int af, const uint8_t *ip)
{
	uint8_t a = (uint8_t)af;
	uint32_t h = hash_seed;

	h = fnv1a(h, iface, strlen(iface));
	h = fnv1a(h, &a, 1);
	h = fnv1a(h, ip, (size_t)ip_len(af));
	return h % HT_BUCKETS;
}

/*
 * A second hash chain keyed by MAC only, so lookups of "all entries with
 * this MAC" (probe target discovery, temp-address detection, and the
 * "also known as" email list) run in proportion to the matches rather
 * than scanning the whole table on every new address.
 */
static unsigned
mac_hash(const uint8_t *mac)
{
	return fnv1a(hash_seed, mac, 6) % HT_BUCKETS;
}

static void
mac_link(struct entry *e)
{
	unsigned idx = mac_hash(e->mac);

	e->mac_prev = NULL;
	e->mac_next = mac_buckets[idx];
	if (mac_buckets[idx])
		mac_buckets[idx]->mac_prev = e;
	mac_buckets[idx] = e;
}

/*
 * O(1) removal via the doubly-linked chain. Uses e->mac (must be the MAC
 * the entry is currently linked under) only to find the bucket head when
 * e is the head; every caller unlinks before mutating e->mac.
 */
static void
mac_unlink(struct entry *e)
{
	if (e->mac_prev)
		e->mac_prev->mac_next = e->mac_next;
	else
		mac_buckets[mac_hash(e->mac)] = e->mac_next;
	if (e->mac_next)
		e->mac_next->mac_prev = e->mac_prev;
	e->mac_next = NULL;
	e->mac_prev = NULL;
}

void
format_mac(const uint8_t *mac, char *buf, size_t len)
{
	snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x",
	         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Count entries currently sharing this MAC, stopping at the cap so the
 * walk (and thus every per-MAC operation) stays bounded. */
static int
mac_entry_count(const uint8_t *mac)
{
	int count = 0;

	for (struct entry *e = mac_buckets[mac_hash(mac)]; e; e = e->mac_next) {
		if (memcmp(e->mac, mac, 6) != 0)
			continue;
		if (++count >= MAX_PER_MAC)
			break;
	}
	return count;
}

static void
mac_cap_warn(const uint8_t *mac)
{
	char macstr[18];

	if (mac_cap_warned)
		return;
	format_mac(mac, macstr, sizeof(macstr));
	/* an error: addresses go unwatched, or rows of the file unread */
	log_err("db: %d address cap reached for %s, ignoring further",
	    MAX_PER_MAC, macstr);
	mac_cap_warned = 1;
}

static uint32_t
read_hash_seed(void)
{
	uint32_t s;
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

	if (fd >= 0) {
		ssize_t n = read(fd, &s, sizeof(s));

		close(fd);
		if (n == (ssize_t)sizeof(s))
			return s;
	}
	/* fallback: still per-process and hard to precompute remotely */
	return 2166136261u ^ (uint32_t)time(NULL) ^ ((uint32_t)getpid() << 16);
}

void
db_init(void)
{
	memset(buckets, 0, sizeof(buckets));
	memset(mac_buckets, 0, sizeof(mac_buckets));
	hash_seed = read_hash_seed();
}

/* Write the directory component of path into dir. */
void
dbdir_from_path(const char *path, char *dir, size_t dirlen)
{
	const char *sl = strrchr(path, '/');

	if (sl && sl != path)
		snprintf(dir, dirlen, "%.*s", (int)(sl - path), path);
	else if (sl)
		snprintf(dir, dirlen, "/");
	else
		snprintf(dir, dirlen, ".");
}

/* Parse "xx:xx:xx:xx:xx:xx" into mac. Returns 0, or -1 if malformed,
 * in which case mac may be partly written. */
static int
parse_mac(const char *s, uint8_t *mac)
{
	unsigned m[6];

	if (sscanf(s, "%x:%x:%x:%x:%x:%x",
	    &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++) {
		if (m[i] > 0xff)
			return -1;
		mac[i] = (uint8_t)m[i];
	}
	return 0;
}

int
db_load(const char *path)
{
	FILE *fp;
	char line[512];
	int count = 0, bad = 0;

	/* Open without following a final-component symlink and reject
	 * non-regular files. The DB directory is owned by the unprivileged
	 * run user, so a planted symlink or FIFO could otherwise make this
	 * root-time read follow a link or block forever. O_NONBLOCK keeps the
	 * open from blocking on a FIFO; it has no effect on a regular file. */
	{
		int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK |
		    O_CLOEXEC);
		struct stat st;

		if (fd < 0) {
			if (errno == ENOENT)
				return 0;
			log_err("db_load: %s: %s", path, strerror(errno));
			return -1;
		}
		if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
			log_err("db_load: %s: not a regular file", path);
			close(fd);
			return -1;
		}
		fp = fdopen(fd, "r");
		if (!fp) {
			log_err("db_load: fdopen: %s", strerror(errno));
			close(fd);
			return -1;
		}
	}

	for (;;) {
		char ipstr[INET6_ADDRSTRLEN];
		char macstr[18];
		char iface[32];
		char first_str[32], last_str[32];
		struct entry *e;
		unsigned idx;
		int af, ilen;
		uint8_t ip[16];
		size_t len = 0;
		int c, truncated = 0;

		/* read one line by hand and count bytes, so the over-long
		 * check does not depend on strlen or a sentinel byte (an
		 * embedded NUL defeats both) */
		while ((c = getc(fp)) != EOF && c != '\n') {
			if (len < sizeof(line) - 1)
				line[len++] = (char)c;
			else
				truncated = 1;
		}
		if (c == EOF && len == 0)
			break;
		line[len] = '\0';

		/* skip a line that did not fit the buffer rather than
		 * parsing a truncated record */
		if (truncated) {
			log_err("db_load: oversized line in %s skipped", path);
			continue;
		}

		if (line[0] == '\0' || line[0] == '#')
			continue;

		if (entry_count >= MAX_ENTRIES) {
			log_err("db_load: entry limit reached (%d), "
			    "truncating", MAX_ENTRIES);
			break;
		}

		char prevmacstr[18] = "";
		int nf;

		nf = sscanf(line,
		    "%45[^,],%17[^,],%31[^,],%31[^,],%31[^,],%17s",
		    ipstr, macstr, iface, first_str, last_str,
		    prevmacstr);
		if (nf < 5)
			goto malformed;

		/* the file is writable by the unprivileged run user; skip an
		 * interface name that is not printable ASCII rather than
		 * print terminal escapes in a report or an alert */
		if (has_nonprint(iface))
			goto malformed;

		if (inet_pton(AF_INET, ipstr, ip) == 1)
			af = AF_INET;
		else if (inet_pton(AF_INET6, ipstr, ip) == 1)
			af = AF_INET6;
		else
			goto malformed;

		/* skip duplicates */
		ilen = ip_len(af);
		idx = hash_key(iface, af, ip);
		int dup = 0;
		for (struct entry *d = buckets[idx]; d; d = d->next) {
			if (d->af == af && memcmp(d->ip, ip, ilen) == 0 &&
			    strcmp(d->iface, iface) == 0) {
				dup = 1;
				break;
			}
		}
		if (dup)
			continue;

		uint8_t mac[6];
		if (parse_mac(macstr, mac) < 0)
			goto malformed;

		/* a file saved before the per-MAC cap existed may hold
		 * more; keep the in-memory chains bounded */
		if (mac_entry_count(mac) >= MAX_PER_MAC) {
			mac_cap_warn(mac);
			continue;
		}

		/* parse timestamps; skip the row if either is malformed, as
		 * with the other field checks, so a corrupt row is not kept
		 * with an epoch-0 time that later looks like a long-silent
		 * station reappearing */
		struct tm tm;
		time_t first_seen, last_seen;

		memset(&tm, 0, sizeof(tm));
		tm.tm_isdst = -1;
		if (!strptime(first_str, "%Y-%m-%dT%H:%M:%S", &tm))
			goto malformed;
		first_seen = mktime(&tm);
		memset(&tm, 0, sizeof(tm));
		tm.tm_isdst = -1;
		if (!strptime(last_str, "%Y-%m-%dT%H:%M:%S", &tm))
			goto malformed;
		last_seen = mktime(&tm);

		/* a time before the epoch, or one mktime() cannot represent
		 * (-1), would make later "now - last_seen" overflow where
		 * time_t is 32 bits; neighbot never writes such a row */
		if (first_seen < 0 || last_seen < 0)
			goto malformed;
		/* a station first seen after its last sighting, as 0.5.17
		 * wrote after the clock was set back, or as a time in the
		 * hour repeated at the DST change reads back: it was first
		 * seen by its last sighting at the latest */
		if (first_seen > last_seen)
			first_seen = last_seen;

		e = calloc(1, sizeof(*e));
		if (!e) {
			log_err("db_load: out of memory");
			fclose(fp);
			return -1;
		}

		e->af = af;
		memcpy(e->ip, ip, ilen);
		memcpy(e->mac, mac, 6);

		/* a malformed previous MAC is left as zero (none) */
		if (nf >= 6 && prevmacstr[0] != '\0' &&
		    parse_mac(prevmacstr, e->prev_mac) < 0)
			memset(e->prev_mac, 0, 6);

		snprintf(e->iface, sizeof(e->iface), "%s", iface);

		e->first_seen = first_seen;
		e->last_seen = e->file_seen = last_seen;

		e->next = buckets[idx];
		buckets[idx] = e;
		mac_link(e);
		entry_count++;
		count++;
		continue;
malformed:
		bad++;
	}

	/* a read error must not look like end of file, or the partial
	 * table would later be saved over the intact file */
	if (ferror(fp)) {
		log_err("db_load: %s: read error", path);
		fclose(fp);
		return -1;
	}

	fclose(fp);
	/* the next save drops them from the file */
	if (bad > 0)
		log_err("db_load: %d malformed row%s in %s skipped", bad,
		    bad == 1 ? "" : "s", path);
	log_msg("loaded %d entries from %s", count, path);
	return count;
}

/*
 * A time stamped on the wall clock when mono_now() read stamp_mono, on
 * the wall clock as it reads now. It keeps its stamp, unless the clock
 * has been set back since, as after a start with the clock ahead: the
 * monotonic clock places it then. That clock alone would not do, as on
 * Linux it stops while the host is suspended. The two clocks tick whole
 * seconds at different moments, and time() can lag the precise time by a
 * clock tick, so up to two seconds less is taken as no step. A stamp_mono
 * of 0 marks a time read from the file, which is kept as it is. A clock
 * set back to the first seconds of 1970 would place it before the epoch,
 * where db_load drops the row: it goes to the epoch then.
 */
static time_t
placed(time_t stamp, time_t stamp_mono, time_t now, time_t mono)
{
	time_t t = now - (mono - stamp_mono);

	if (stamp_mono != 0 && t < stamp - 2)
		return t > 0 ? t : 0;
	return stamp;
}

/* When an entry was last seen. It is never placed before the time read
 * from the file, which a clock still behind at the sighting would replace
 * otherwise. */
static time_t
seen_time(const struct entry *e, time_t now, time_t mono)
{
	time_t t = placed(e->last_seen, e->seen_mono, now, mono);

	return t > e->file_seen ? t : e->file_seen;
}

int
db_save(const char *path)
{
	char tmp[PATH_MAX];
	FILE *fp;
	int fd, count = 0, n;
	time_t now = time(NULL), mono = mono_now();

	n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if (n < 0 || (size_t)n >= sizeof(tmp)) {
		log_err("db_save: path too long");
		return -1;
	}

	/* remove stale temp file, then create exclusively to prevent
	 * symlink attacks (O_NOFOLLOW + O_EXCL) with fixed permissions */
	(void)unlink(tmp);
	fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0640);
	if (fd < 0) {
		log_err("db_save: %s: %s", tmp, strerror(errno));
		return -1;
	}
	fp = fdopen(fd, "w");
	if (!fp) {
		log_err("db_save: fdopen: %s", strerror(errno));
		close(fd);
		unlink(tmp);
		return -1;
	}

	for (unsigned i = 0; i < HT_BUCKETS; i++) {
		for (struct entry *e = buckets[i]; e; e = e->next) {
			char ipstr[INET6_ADDRSTRLEN];
			char first_str[32], last_str[32];
			struct tm tm;
			time_t seen = seen_time(e, now, mono);
			time_t first = placed(e->first_seen, e->first_mono, now,
			    mono);

			/* the first sighting is placed like the last one, and
			 * never written after it: when the two disagree, last_seen
			 * is kept, as on Linux a suspend places a first sighting
			 * stamped with the clock ahead too late */
			if (first > seen)
				first = seen;
			inet_ntop(e->af, e->ip, ipstr, sizeof(ipstr));

			localtime_r(&first, &tm);
			strftime(first_str, sizeof(first_str),
			         "%Y-%m-%dT%H:%M:%S", &tm);
			localtime_r(&seen, &tm);
			strftime(last_str, sizeof(last_str),
			         "%Y-%m-%dT%H:%M:%S", &tm);

			fprintf(fp, "%s,"
			        "%02x:%02x:%02x:%02x:%02x:%02x,"
			        "%s,%s,%s,"
			        "%02x:%02x:%02x:%02x:%02x:%02x\n",
			        ipstr,
			        e->mac[0], e->mac[1], e->mac[2],
			        e->mac[3], e->mac[4], e->mac[5],
			        e->iface, first_str, last_str,
			        e->prev_mac[0], e->prev_mac[1],
			        e->prev_mac[2], e->prev_mac[3],
			        e->prev_mac[4], e->prev_mac[5]);
			count++;
		}
	}

	if (ferror(fp)) {
		log_err("db_save: write error");
		fclose(fp);
		unlink(tmp);
		return -1;
	}

	/* get the data on disk before the rename so a crash cannot leave a
	 * zero-length or partial database in place of the previous good one */
	if (fflush(fp) != 0 || fsync(fileno(fp)) != 0) {
		log_err("db_save: fsync: %s", strerror(errno));
		fclose(fp);
		unlink(tmp);
		return -1;
	}

	if (fclose(fp) != 0) {
		log_err("db_save: fclose: %s", strerror(errno));
		unlink(tmp);
		return -1;
	}

	if (rename(tmp, path) != 0) {
		log_err("db_save: rename: %s", strerror(errno));
		unlink(tmp);
		return -1;
	}
	dirty = 0;

	/* fsync the directory so the rename itself survives a crash */
	{
		char dir[PATH_MAX];
		int dfd;

		dbdir_from_path(path, dir, sizeof(dir));
		dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dfd >= 0) {
			if (fsync(dfd) != 0)
				log_err("db_save: fsync %s: %s", dir,
				    strerror(errno));
			close(dfd);
		}
	}

	log_msg("saved %d entries to %s", count, path);
	return count;
}

static int
is_zero_mac(const uint8_t *mac)
{
	for (int i = 0; i < 6; i++)
		if (mac[i] != 0)
			return 0;
	return 1;
}

/* Returns EVENT_NEW, EVENT_CHANGED, EVENT_FLIPFLOP, EVENT_REAPPEARED,
 * or 0 (no change).
 * If EVENT_CHANGED or EVENT_FLIPFLOP, old_mac is filled with the previous MAC.
 * If EVENT_CHANGED, EVENT_FLIPFLOP or EVENT_REAPPEARED, old_last_seen is
 * filled with the previous last_seen. */
int
db_update(int af, const uint8_t *ip, const uint8_t *mac,
          const char *iface, uint8_t *old_mac, time_t *old_last_seen)
{
	unsigned idx = hash_key(iface, af, ip);
	int ilen = ip_len(af);
	time_t now = time(NULL);

	for (struct entry *e = buckets[idx]; e; e = e->next) {
		if (e->af == af && memcmp(e->ip, ip, ilen) == 0 &&
		    strcmp(e->iface, iface) == 0) {
			time_t mono = mono_now();
			time_t prev = seen_time(e, now, mono);
			/* How long the station was silent: by the monotonic
			 * clock once it has been seen since the start, as a
			 * wall-clock step would make a station seen while the
			 * clock was behind look silent for the whole step */
			time_t silent = e->seen_mono != 0 ?
			    mono - e->seen_mono : now - prev;

			e->last_seen = now;
			e->seen_mono = mono;
			dirty = 1;
			if (memcmp(e->mac, mac, 6) != 0) {
				int ev;

				if (old_mac)
					memcpy(old_mac, e->mac, 6);
				if (old_last_seen)
					*old_last_seen = prev;
				if (!is_zero_mac(e->prev_mac) &&
				    memcmp(mac, e->prev_mac, 6) == 0)
					ev = EVENT_FLIPFLOP;
				else
					ev = EVENT_CHANGED;
				/* the new MAC is at its cap: report the change
				 * but keep the entry under its current MAC
				 * rather than grow that MAC's chain past
				 * MAX_PER_MAC. Dropping it instead would turn
				 * the owner's next packet into a new station. */
				if (mac_entry_count(mac) >= MAX_PER_MAC) {
					mac_cap_warn(mac);
					return ev;
				}

				/* the MAC changed, so move the entry to its
				 * new MAC bucket to keep the index consistent */
				mac_unlink(e);
				memcpy(e->prev_mac, e->mac, 6);
				memcpy(e->mac, mac, 6);
				mac_link(e);
				return ev;
			}
			if (silent >= REAPPEAR_SECS) {
				if (old_last_seen)
					*old_last_seen = prev;
				return EVENT_REAPPEARED;
			}
			return 0;
		}
	}

	/* new entry */
	if (entry_count >= MAX_ENTRIES) {
		if (!limit_warned) {
			log_err("db_update: entry limit reached (%d)",
			    MAX_ENTRIES);
			limit_warned = 1;
		}
		return 0;
	}

	/* Cap total entries per MAC. Enforced here, on a MAC change above and
	 * in db_load, this bounds every per-MAC chain walk, so an on-link
	 * flood under one MAC (privacy-address churn, or an IPv4 subnet swept
	 * under one MAC) cannot make per-packet work grow with the table. A
	 * legitimate neighbour stays far below the limit. */
	if (mac_entry_count(mac) >= MAX_PER_MAC) {
		mac_cap_warn(mac);
		return 0;
	}

	struct entry *e = calloc(1, sizeof(*e));
	if (!e) {
		log_err("db_update: out of memory");
		return 0;
	}

	e->af = af;
	memcpy(e->ip, ip, ilen);
	memcpy(e->mac, mac, 6);
	snprintf(e->iface, sizeof(e->iface), "%s", iface);
	e->first_seen = now;
	e->last_seen = now;
	e->seen_mono = e->first_mono = mono_now();
	e->next = buckets[idx];
	buckets[idx] = e;
	mac_link(e);
	entry_count++;
	dirty = 1;
	return EVENT_NEW;
}

/* Build a comma-separated string of other IPs associated with this MAC,
 * excluding the given af+ip. Returns the number of other IPs found. */
int
db_other_ips(const uint8_t *mac, int exclude_af, const uint8_t *exclude_ip,
             char *buf, size_t len)
{
	int count = 0;
	int full = 0;
	size_t off = 0;

	buf[0] = '\0';

	for (struct entry *e = mac_buckets[mac_hash(mac)]; e && !full;
	     e = e->mac_next) {
		struct entry *p;

		if (memcmp(e->mac, mac, 6) != 0)
			continue;
		if (e->af == exclude_af &&
		    memcmp(e->ip, exclude_ip, ip_len(exclude_af)) == 0)
			continue;
		/* a router can have the same link-local address on several
		 * interfaces, each with its entry: list it once */
		for (p = e->mac_prev; p; p = p->mac_prev)
			if (p->af == e->af && memcmp(p->mac, mac, 6) == 0 &&
			    memcmp(p->ip, e->ip, ip_len(e->af)) == 0)
				break;
		if (p)
			continue;

		char ipstr[INET6_ADDRSTRLEN];
		inet_ntop(e->af, e->ip, ipstr, sizeof(ipstr));

		int n;
		if (count == 0)
			n = snprintf(buf + off, len - off, "%s", ipstr);
		else
			n = snprintf(buf + off, len - off, ", %s", ipstr);
		if (n < 0 || (size_t)n >= len - off) {
			buf[off] = '\0';
			full = 1;
		} else {
			off += n;
		}
		count++;
	}
	return count;
}

/* The addresses to probe when mac shows up at exclude_ip */
int
db_find_other_entries(const uint8_t *mac, int exclude_af,
                      const uint8_t *exclude_ip,
                      struct db_entry_info *out, int max)
{
	int count = 0;

	for (struct entry *e = mac_buckets[mac_hash(mac)]; e && count < max;
	     e = e->mac_next) {
		if (memcmp(e->mac, mac, 6) != 0)
			continue;
		/* only probe same address family */
		if (e->af != exclude_af)
			continue;
		if (memcmp(e->ip, exclude_ip, ip_len(exclude_af)) == 0)
			continue;
		/* skip link-local entries */
		if (e->af == AF_INET6 && IS_LINKLOCAL6(e->ip))
			continue;
		if (e->af == AF_INET && IS_LINKLOCAL4(e->ip))
			continue;
		/* Skip IPv6 addresses not derived from the MAC. A device
		 * leaves its temporary ones behind when it rotates them or
		 * changes prefix, and each would be reported as moved. The
		 * stale non-EUI-64 sweep reaps them instead. */
		if (e->af == AF_INET6 && !is_eui64(e->ip, mac))
			continue;

		out[count].af = e->af;
		memcpy(out[count].ip, e->ip, 16);
		snprintf(out[count].iface, sizeof(out[count].iface),
		    "%s", e->iface);
		count++;
	}
	return count;
}

/* Whether (iface, af, ip) is recorded with this MAC, or with any MAC
 * when mac is NULL. */
int
db_known(int af, const uint8_t *ip, const uint8_t *mac, const char *iface)
{
	unsigned idx = hash_key(iface, af, ip);
	int ilen = ip_len(af);

	for (struct entry *e = buckets[idx]; e; e = e->next) {
		if (e->af == af && memcmp(e->ip, ip, ilen) == 0 &&
		    strcmp(e->iface, iface) == 0)
			return mac == NULL || memcmp(e->mac, mac, 6) == 0;
	}
	return 0;
}

/* Remove the entry at (iface, af, ip) if its current MAC matches.
 * Returns 1 if removed, 0 otherwise. */
int
db_delete(int af, const uint8_t *ip, const uint8_t *mac, const char *iface)
{
	unsigned idx = hash_key(iface, af, ip);
	int ilen = ip_len(af);
	struct entry *prev = NULL;

	for (struct entry *e = buckets[idx]; e; prev = e, e = e->next) {
		if (e->af != af)
			continue;
		if (memcmp(e->ip, ip, ilen) != 0)
			continue;
		if (strcmp(e->iface, iface) != 0)
			continue;
		if (memcmp(e->mac, mac, 6) != 0)
			return 0;
		if (prev)
			prev->next = e->next;
		else
			buckets[idx] = e->next;
		mac_unlink(e);
		free(e);
		entry_count--;
		dirty = 1;
		return 1;
	}
	return 0;
}

/* Remove entries whose last_seen is older than idle_secs, either all of
 * them or, with temp_only, only non-EUI-64, non-link-local IPv6 ones.
 * Returns the number of entries removed. */
static int
expire(time_t idle_secs, int temp_only)
{
	time_t now = time(NULL), mono = mono_now();
	int removed = 0;

	if (idle_secs <= 0)
		return 0;

	for (unsigned i = 0; i < HT_BUCKETS; i++) {
		struct entry *prev = NULL;
		struct entry *e = buckets[i];

		while (e) {
			struct entry *next = e->next;

			if ((temp_only && (e->af != AF_INET6 ||
			    IS_LINKLOCAL6(e->ip) || is_eui64(e->ip, e->mac))) ||
			    now - seen_time(e, now, mono) <= idle_secs) {
				prev = e;
				e = next;
				continue;
			}

			if (prev)
				prev->next = next;
			else
				buckets[i] = next;
			mac_unlink(e);
			free(e);
			entry_count--;
			removed++;
			e = next;
		}
	}
	if (removed > 0)
		dirty = 1;
	return removed;
}

/* Remove entries whose last_seen is older than idle_secs.
 * Returns the number of entries removed. */
int
db_expire(time_t idle_secs)
{
	return expire(idle_secs, 0);
}

/* Remove non-EUI-64, non-link-local IPv6 entries idle for longer than
 * idle_secs.  Reaps stale RFC 4941 temporary addresses left behind by
 * address rotation, an offline device or a prefix change.  Returns the
 * number of entries removed. */
int
db_expire_temp(time_t idle_secs)
{
	return expire(idle_secs, 1);
}

/* Check if MAC already has a non-EUI-64 IPv6 in the same /64 on iface.
 * Used to detect temporary address rotation (RFC 4941) and link-local
 * address rotation. fe80::/64 is the same on every link, so addresses
 * the same MAC uses on another interface are not siblings. */
int
db_has_temp_in_prefix(const uint8_t *mac, const uint8_t *ip6,
                      const char *iface)
{
	for (struct entry *e = mac_buckets[mac_hash(mac)]; e; e = e->mac_next) {
		if (e->af != AF_INET6)
			continue;
		if (memcmp(e->mac, mac, 6) != 0)
			continue;
		if (strcmp(e->iface, iface) != 0)
			continue;
		/* same /64 prefix */
		if (memcmp(e->ip, ip6, 8) != 0)
			continue;
		/* skip the IP itself */
		if (memcmp(e->ip, ip6, 16) == 0)
			continue;
		/* skip EUI-64 derived addresses */
		if (is_eui64(e->ip, mac))
			continue;
		return 1;
	}
	return 0;
}

static int
report_cmp(const void *a, const void *b)
{
	const struct entry *ea = *(const struct entry *const *)a;
	const struct entry *eb = *(const struct entry *const *)b;
	int r;

	r = strcmp(ea->iface, eb->iface);
	if (r != 0)
		return r;
	r = memcmp(ea->mac, eb->mac, 6);
	if (r != 0)
		return r;
	/* IPv4 before IPv6 */
	if (ea->af != eb->af)
		return ea->af == AF_INET ? -1 : 1;
	return memcmp(ea->ip, eb->ip, ip_len(ea->af));
}

void
db_report(FILE *fp)
{
	struct entry **list;
	unsigned n = 0;

	/* collect all entries into a flat array */
	list = calloc(entry_count ? entry_count : 1, sizeof(*list));
	if (!list) {
		fprintf(fp, "out of memory\n");
		return;
	}

	for (unsigned i = 0; i < HT_BUCKETS; i++)
		for (struct entry *e = buckets[i]; e; e = e->next)
			if (n < entry_count)
				list[n++] = e;

	if (n == 0) {
		fprintf(fp, "database is empty\n");
		free(list);
		return;
	}

	qsort(list, n, sizeof(*list), report_cmp);

	const char *cur_iface = NULL;
	const uint8_t *cur_mac = NULL;

	for (unsigned i = 0; i < n; i++) {
		struct entry *e = list[i];
		char ipstr[INET6_ADDRSTRLEN];
		char first_str[32], last_str[32];
		struct tm tm;

		/* interface header */
		if (!cur_iface || strcmp(cur_iface, e->iface) != 0) {
			if (cur_iface)
				fprintf(fp, "\n");
			fprintf(fp, "=== %s ===\n", e->iface);
			cur_iface = e->iface;
			cur_mac = NULL;
		}

		/* MAC header */
		if (!cur_mac || memcmp(cur_mac, e->mac, 6) != 0) {
			char macstr[18];
			const char *vendor;

			format_mac(e->mac, macstr, sizeof(macstr));
			vendor = oui_lookup(e->mac);
			fprintf(fp, "\n  %s (%s)\n", macstr,
			    vendor ? vendor : "<unknown>");
			cur_mac = e->mac;
		}

		/* IP line */
		inet_ntop(e->af, e->ip, ipstr, sizeof(ipstr));

		memset(&tm, 0, sizeof(tm));
		localtime_r(&e->first_seen, &tm);
		strftime(first_str, sizeof(first_str),
		    "%Y-%m-%d %H:%M", &tm);

		memset(&tm, 0, sizeof(tm));
		localtime_r(&e->last_seen, &tm);
		strftime(last_str, sizeof(last_str),
		    "%Y-%m-%d %H:%M", &tm);

		fprintf(fp, "        %-40s first %s    last %s\n",
		    ipstr, first_str, last_str);
	}

	free(list);
}

void
db_free(void)
{
	for (unsigned i = 0; i < HT_BUCKETS; i++) {
		struct entry *e = buckets[i];
		while (e) {
			struct entry *next = e->next;
			free(e);
			e = next;
		}
		buckets[i] = NULL;
	}
	memset(mac_buckets, 0, sizeof(mac_buckets));
	entry_count = 0;
	limit_warned = 0;
	mac_cap_warned = 0;
	dirty = 0;
}

/* Whether the table changed since it was loaded or last saved, last
 * seen times included, which change without any event. */
int
db_dirty(void)
{
	return dirty;
}
