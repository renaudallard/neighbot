# OpenBSD and NetBSD look for local manual pages in PREFIX/man
_MANSUB != case "$$(uname -s)" in OpenBSD|NetBSD) echo man ;; *) echo share/man ;; esac

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/sbin
MANDIR  ?= $(PREFIX)/$(_MANSUB)

CC      ?= cc
CFLAGS  ?= -O2 -pipe
CFLAGS  += -Wall -Wextra -Wpedantic -Wformat=2
CFLAGS  += -fstack-protector-strong
LDFLAGS += -Wl,-z,relro -Wl,-z,now
# Fortify unless the flags already set a level, as a distribution's do.
# Not a CPPFLAGS default: the sys.mk of NetBSD and OpenBSD define it.
_FORTIFY != case "$(CPPFLAGS) $(CFLAGS)" in *_FORTIFY_SOURCE*) ;; *) echo -D_FORTIFY_SOURCE=2 ;; esac

# Flags that must survive a command-line CFLAGS override (e.g. RPM %{optflags}).
# GNU Make ignores CFLAGS += when CFLAGS is set on the command line, so these
# go into internal variables referenced directly in the compile rules.
# _ALIAS keeps the packet parsers (which overlay structs on the capture
# buffer) well-defined even when a distro replaces CFLAGS. The library
# goes in _LIBS for the same reason with LDFLAGS.
_STD = -std=c11
_GNU_SOURCE != [ "$$(uname -s)" = Linux ] && echo -D_GNU_SOURCE || true
_ALIAS = -fno-strict-aliasing
_LIBS = -lpcap
# fixed in neighbot.h (DEFAULT_DBDIR); -f and -o relocate the files
_DBDIR = /var/neighbot

SRCS = neighbot.c log.c db.c parse.c notify.c capture.c oui.c probe.c
# for the tests and fuzz targets, whose one command leaves no .d files
HDRS = neighbot.h log.h db.h parse.h notify.h capture.h oui.h probe.h
OBJS = $(SRCS:.c=.o)
DEPS = $(SRCS:.c=.d)
BIN  = neighbot

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(OBJS) $(LDFLAGS) $(_LIBS) -o $@

.c.o:
	$(CC) $(_STD) $(_GNU_SOURCE) $(_ALIAS) $(_FORTIFY) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $<

-include $(DEPS)

clean:
	rm -f $(BIN) $(OBJS) $(DEPS) fuzz_parse fuzz_dbload fuzz_ouiload
	rm -f oui.txt.raw oui.txt.tmp
	rm -f tests/test_parse tests/test_dbload tests/test_dbexpire tests/test_ouiload tests/test_probe tests/test_capture tests/test_notify

oui.txt:
	$(MAKE) oui-update

# Download to a temporary file and only replace oui.txt with a non-empty
# result, so a failed download never leaves an empty or partial file.
# Use curl where installed, else wget, which BusyBox has, else the
# fetch(1) of FreeBSD or the ftp(1) of OpenBSD and NetBSD, which all
# fail on an HTTP error. The server refuses the user agent fetch(1) sends
# by default.
_OUIURL = https://standards-oui.ieee.org/oui/oui.txt
oui-update:
	if command -v curl >/dev/null 2>&1; then \
		curl -fsSL -o oui.txt.raw $(_OUIURL); \
	elif command -v wget >/dev/null 2>&1; then \
		wget -q -O oui.txt.raw $(_OUIURL); \
	elif command -v fetch >/dev/null 2>&1; then \
		fetch -q --user-agent=fetch -o oui.txt.raw $(_OUIURL); \
	else \
		ftp -o oui.txt.raw $(_OUIURL); \
	fi
	awk '/\(hex\)/ { gsub(/-/, ":", $$1); v=""; \
	for (i=3; i<=NF; i++) v = v (i>3?" ":"") $$i; \
	print tolower($$1) " " v }' oui.txt.raw > oui.txt.tmp
	rm -f oui.txt.raw
	test -s oui.txt.tmp
	mv oui.txt.tmp oui.txt

# The daemon hands _DBDIR to the user it runs as, so install(1), which
# sets the mode of a file by path once written, must not write there as
# root: that user could swap in a link to any file. Write the OUI file in
# a directory of /var, which root owns, and move it into _DBDIR: mv(1)
# then renames it to the same name there, which replaces a link instead
# of following it, where naming the file as target would follow a link
# to a directory. Keep the mode the daemon gives _DBDIR.
install: $(BIN) oui.txt
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(BIN) $(DESTDIR)$(BINDIR)/$(BIN)
	install -d $(DESTDIR)$(MANDIR)/man8
	install -m 644 neighbot.8 $(DESTDIR)$(MANDIR)/man8/neighbot.8
	install -d -m 750 $(DESTDIR)$(_DBDIR)
	install -d -m 700 $(DESTDIR)/var/.neighbot-oui
	install -m 644 oui.txt $(DESTDIR)/var/.neighbot-oui/oui.txt
	mv -f $(DESTDIR)/var/.neighbot-oui/oui.txt $(DESTDIR)$(_DBDIR)
	rmdir $(DESTDIR)/var/.neighbot-oui

# The unit and rc script name /usr/local/sbin; point them at BINDIR.
# Remove what is there first: the redirect and chmod(1) would follow a
# link, as the one to /dev/null that masks a unit.
install-systemd: install
	install -d $(DESTDIR)/etc/systemd/system
	rm -f $(DESTDIR)/etc/systemd/system/neighbot.service
	sed 's|/usr/local/sbin/|$(BINDIR)/|' neighbot.service \
	    > $(DESTDIR)/etc/systemd/system/neighbot.service
	chmod 644 $(DESTDIR)/etc/systemd/system/neighbot.service

install-rcd: install
	install -d $(DESTDIR)/etc/rc.d
	rm -f $(DESTDIR)/etc/rc.d/neighbot
	sed 's|/usr/local/sbin/|$(BINDIR)/|' neighbot.rc \
	    > $(DESTDIR)/etc/rc.d/neighbot
	chmod 755 $(DESTDIR)/etc/rc.d/neighbot

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BIN)
	rm -f $(DESTDIR)$(MANDIR)/man8/neighbot.8
	rm -f $(DESTDIR)$(_DBDIR)/oui.txt
	rm -f $(DESTDIR)/etc/systemd/system/neighbot.service
	rm -f $(DESTDIR)/etc/rc.d/neighbot

# Fuzz targets (requires clang with libFuzzer support)
FUZZ_CC      = clang
FUZZ_CFLAGS  = -std=c11 -g -O1 -fno-omit-frame-pointer $(_GNU_SOURCE)
FUZZ_CFLAGS += -fno-strict-aliasing
FUZZ_CFLAGS += -fsanitize=fuzzer,address,undefined
FUZZ_CFLAGS += -fno-sanitize-recover=undefined
FUZZ_LDFLAGS = -fsanitize=fuzzer,address,undefined -lpcap

fuzz: fuzz_parse fuzz_dbload fuzz_ouiload

# fuzz_parse.c includes parse.c, to see its copy of the frame
fuzz_parse: fuzz/fuzz_parse.c tests/nd_cksum.h parse.c db.c oui.c log.c $(HDRS)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ fuzz/fuzz_parse.c db.c oui.c log.c $(FUZZ_LDFLAGS)

fuzz_dbload: fuzz/fuzz_dbload.c fuzz/fuzz_tmp.h db.c oui.c log.c $(HDRS)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ fuzz/fuzz_dbload.c db.c oui.c log.c $(FUZZ_LDFLAGS)

fuzz_ouiload: fuzz/fuzz_ouiload.c fuzz/fuzz_tmp.h oui.c log.c $(HDRS)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ fuzz/fuzz_ouiload.c oui.c log.c $(FUZZ_LDFLAGS)

fuzz-clean:
	rm -f fuzz_parse fuzz_dbload fuzz_ouiload

# Test harnesses (for valgrind, no sanitizers)
test: tests/test_parse tests/test_dbload tests/test_dbexpire tests/test_ouiload tests/test_probe tests/test_capture tests/test_notify

tests/test_parse: tests/test_parse.c tests/nd_cksum.h parse.c db.c oui.c log.c $(HDRS)
	$(CC) $(_STD) $(_GNU_SOURCE) $(_ALIAS) $(_FORTIFY) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_parse.c parse.c db.c oui.c log.c $(LDFLAGS) $(_LIBS)

# test_dbload.c includes db.c, to see its static hash functions, and has
# its own log functions
tests/test_dbload: tests/test_dbload.c db.c oui.c $(HDRS)
	$(CC) $(_STD) $(_GNU_SOURCE) $(_ALIAS) $(_FORTIFY) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_dbload.c oui.c $(LDFLAGS) $(_LIBS)

tests/test_dbexpire: tests/test_dbexpire.c db.c oui.c log.c $(HDRS)
	$(CC) $(_STD) $(_GNU_SOURCE) $(_ALIAS) $(_FORTIFY) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_dbexpire.c db.c oui.c log.c $(LDFLAGS) $(_LIBS)

tests/test_ouiload: tests/test_ouiload.c oui.c log.c $(HDRS)
	$(CC) $(_STD) $(_GNU_SOURCE) $(_ALIAS) $(_FORTIFY) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_ouiload.c oui.c log.c $(LDFLAGS) $(_LIBS)

tests/test_probe: tests/test_probe.c probe.c log.c db.c oui.c $(HDRS)
	$(CC) $(_STD) $(_GNU_SOURCE) $(_ALIAS) $(_FORTIFY) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_probe.c probe.c log.c db.c oui.c $(LDFLAGS) $(_LIBS)

tests/test_capture: tests/test_capture.c capture.c log.c $(HDRS)
	$(CC) $(_STD) $(_GNU_SOURCE) $(_ALIAS) $(_FORTIFY) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_capture.c capture.c log.c $(LDFLAGS) $(_LIBS)

# test_notify.c includes notify.c, to see its static count of children
tests/test_notify: tests/test_notify.c notify.c db.c oui.c log.c $(HDRS)
	$(CC) $(_STD) $(_GNU_SOURCE) $(_ALIAS) $(_FORTIFY) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_notify.c db.c oui.c log.c $(LDFLAGS) $(_LIBS)

test-clean:
	rm -f tests/test_parse tests/test_dbload tests/test_dbexpire tests/test_ouiload tests/test_probe tests/test_capture tests/test_notify

.PHONY: all clean install install-systemd install-rcd oui-update uninstall
.PHONY: fuzz fuzz-clean
.PHONY: test test-clean
