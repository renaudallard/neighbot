Name: neighbot
Version: 0.5.20
Release: 1%{?dist}
Summary: Network neighbor monitoring daemon

Group: System Environment/Daemons
License: BSD-2-Clause
URL: https://github.com/renaudallard/neighbot
Source0: %{name}-%{version}.tar.gz
BuildRoot: %{_tmppath}/%{name}-%{version}-%{release}-root-%(%{__id_u} -n)

BuildRequires: gcc, make, libpcap-devel, systemd-rpm-macros

%description
Passively watches ARP and NDP traffic on all Ethernet interfaces, records
IP-to-MAC mappings, and alerts you when something changes. Like arpwatch,
but also handles IPv6. Single-threaded, single binary, no dependencies
beyond libpcap.

%prep
%setup -q

%build
# set_build_flags exports the distro LDFLAGS (hardening, PIE on EL9),
# which the Makefile appends to. CFLAGS replaces the Makefile's, so keep
# its stack protector level: SUSE optflags only have -fstack-protector.
# SUSE flags do not build PIE either, so ask for it explicitly.
%{?set_build_flags}
export LDFLAGS="${LDFLAGS:-} -pie"
make %{?_smp_mflags} CFLAGS="%{optflags} -fstack-protector-strong -fPIE"

%install
rm -rf $RPM_BUILD_ROOT
# %{_sbindir} resolves to /usr/sbin on older RPM distros and /usr/bin
# on Fedora 42+ (UsrMove).  Defer to the macro so the install path
# matches the %files spec on either layout.
make install PREFIX=/usr DESTDIR=$RPM_BUILD_ROOT BINDIR=%{_sbindir}
install -D -m 0644 neighbot.service $RPM_BUILD_ROOT%{_unitdir}/neighbot.service
sed -i 's|/usr/local/sbin|%{_sbindir}|' $RPM_BUILD_ROOT%{_unitdir}/neighbot.service

%clean
rm -rf $RPM_BUILD_ROOT

%files
%defattr(-,root,root,-)
%license LICENSE
%{_sbindir}/neighbot
%doc
%{_mandir}/man8/neighbot.8.gz
%{_unitdir}/neighbot.service
# a ghost, so that an upgrade does not give it back to nobody while a
# daemon with another -u uses it; the daemon sets owner and mode itself
%ghost %attr(0750,nobody,nobody) %dir /var/neighbot
/var/neighbot/oui.txt

%post
if [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl daemon-reload >/dev/null 2>&1 || :
fi

%preun
# on erase, also disable the unit: a wants link left behind would make
# a later reinstall come up enabled
if [ $1 -eq 0 ] && [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl --no-reload --quiet disable --now neighbot.service 2>/dev/null || :
fi

%postun
if [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl daemon-reload >/dev/null 2>&1 || :
    # on upgrade, restart a running daemon so the new binary is used
    if [ $1 -ge 1 ]; then
        /usr/bin/systemctl try-restart neighbot.service >/dev/null 2>&1 || :
    fi
fi

%changelog
* Thu Dec 24 2026 Renaud Allard <renaud@allard.it> 0.5.20-1
- Monitor more than three interfaces on OpenBSD, and skip the ports
  of team, trunk, aggr and lagg interfaces, address labels and ifb
  devices
- Do not report the IPv6 addresses that privacy extensions leave
  behind as moved, nor stations that use a MAC address of this host
- Read the host's addresses again before each try of a probe, and
  never probe from a carp address on FreeBSD
- Report the EUI-64 address of an absent station that another MAC
  claims as a new station
- Try a failed save again after ten seconds, and log its reason,
  malformed database rows and notifications killed after two minutes
- Refuse interfaces captured with zero-copy BPF on FreeBSD
- Keep the owner of /var/neighbot when the RPM is upgraded, mark the
  OpenBSD packages as amd64 and let pkg_add upgrade them
- Let rcctl find a daemon with special characters in its flags on
  OpenBSD; one started by the old rc script must be killed by hand
  once

* Thu Dec 03 2026 Renaud Allard <renaud@allard.it> 0.5.19-1
- Do not report the host's own addresses as moved: virtual addresses
  of VRRP, keepalived and carp, addresses on a bridge above a
  monitored port and labelled aliases
- Count the subnets of skipped macvlan and carp interfaces as local
- Probe from an address the probed station can answer, and stop
  offering probes once no slot is left
- Print only errors in report mode, fail on a closed stdout, and say
  why an OUI file given with -o cannot be used
- Fall back to the mac-vendor OUI file without -o, so the OpenBSD rc
  script no longer names it
- Run sendmail with SIGPIPE at its default, and log the signal that
  ended it
- Install the unit and rc script without following a link, and ship
  the license in the RPM and Alpine packages

* Tue Nov 03 2026 Renaud Allard <renaud@allard.it> 0.5.18-1
- Process every frame that some common host acts on and drop only what
  all of them drop: any number of extension and fragment headers,
  stacked priority tags, Redirects, NAs from :: and more ARP forms
- Report a spoof of a recorded address as a change, also during a
  flood of foreign addresses and before the router advertises again
- Report fragmented Neighbor Discovery, which OpenBSD and NetBSD act on
- Keep the main loop going under a flood on Linux, and drop an
  interface that is removed or renamed
- Keep last_seen and first_seen right across wall clock steps
- Reset the inherited signal state and count only notification
  children against the cap
- Never open libpcap's D-Bus device as root, install the OUI file
  without following links, and ship /var/neighbot 0750 in packages

* Sat Oct 10 2026 Renaud Allard <renaud@allard.it> 0.5.17-1
- Fix the build on FreeBSD and NetBSD
- Keep monitoring across link down/up and re-read interface addresses
  and MACs at runtime
- Send probes from the host's own address, skip bridge ports and
  capture bridges in promiscuous mode
- Detect forged RAs and RSs, ND behind extension headers, priority
  tagged frames, ARP hardware type 6 and broadcast MAC claims
- Never chown the database file as root, only chown the default
  directory, and strip control characters from file strings
- Fix storm, temporary address and bogon alerts and packaging issues

* Fri Jul 10 2026 Renaud Allard <renaud@allard.it> 0.5.16-1
- Cap total entries per MAC and walk the MAC chain in the temporary-
  address sweep, so per-packet work stays constant-time under a flood

* Fri Jul 10 2026 Renaud Allard <renaud@allard.it> 0.5.15-1
- Do not stamp the bogon cooldown for a report the global cap drops
- Bound the per-MAC temporary-address count walk
- Raise the per-MAC temporary-address cap to 64 and document it

* Thu Jul 09 2026 Renaud Allard <renaud@allard.it> 0.5.14-1
- Harden database and OUI file reads against symlink and FIFO attacks
- Bound on-link denial of service: debounced saves, rate-limited bogon
  reporting, and randomized, doubly-linked, capped hash indices
- Run the expire sweep after a backward wall-clock step

* Wed Jul 08 2026 Renaud Allard <renaud@allard.it> 0.5.13-1
- Fix a local privilege escalation in the startup database chown/chmod
- Drop off-link spoofed NDP by requiring hop limit 255 on NS/NA
- Key neighbor entries by interface to stop false flip-flop alerts
- Robustness and documentation fixes from a code audit

* Tue Jun 02 2026 Renaud Allard <renaud@allard.it> 0.5.12-1
- Read database lines by counting bytes so an embedded NUL cannot split a record
- Add hysteresis to notification suppression to stop log flapping

* Tue Jun 02 2026 Renaud Allard <renaud@allard.it> 0.5.11-1
- Keep -fno-strict-aliasing in RPM builds (was dropped by CFLAGS override)
- Resume notifications as soon as a child slot frees
- Robustness fixes from a follow-up code audit (OUI, RA withdrawal, db_load)

* Mon Jun 01 2026 Renaud Allard <renaud@allard.it> 0.5.10-1
- Cap concurrent notification children to bound event floods
- Validate Router Advertisement hop limit and source before learning prefixes
- Harden packet, OUI and database parsing from a code audit

* Sat May 23 2026 Renaud Allard <renaud@allard.it> 0.5.9-1
- Drop obsolete addresses from the database

* Fri Apr 17 2026 Renaud Allard <renaud@allard.it> 0.5.8-1
- Learn on-link IPv6 prefixes from Router Advertisements

* Thu Mar 19 2026 Renaud Allard <renaud@allard.it> 0.5.7-1
- Detect flip-flop storms and suppress notification flood

* Fri Mar 06 2026 Renaud Allard <renaud@allard.it> 0.5.6-1
- Fix false moved alerts on IPv6 temporary address rotation

* Tue Mar 03 2026 Renaud Allard <renaud@allard.it> 0.5.5-1
- Auto-skip VLAN trunk parents when subinterfaces exist
- Suppress cross-VLAN bogon alerts for known subnets

* Fri Feb 27 2026 Renaud Allard <renaud@allard.it> 0.5.3-1
- Skip probing the local host's own IPs to prevent false moved alerts
- Fix false moved alerts for NDP packets without link-layer address option
- Fix zombie leak in notify_report_open error path
- Add -B flag for bogon notification rate limiting
- Add test_probe, test_capture, test_notify harnesses

* Wed Feb 25 2026 Renaud Allard <renaud@allard.it> 0.5.0-1
- Add -r report mode to print database summary

* Wed Feb 25 2026 Renaud Allard <renaud@allard.it> 0.4.1-1
- Fix pledge violation on OpenBSD from pcap_stats ioctl

* Wed Feb 25 2026 Renaud Allard <renaud@allard.it> 0.4.0-1
- Async notifications, hardening flags, input validation, pcap drop logging

* Wed Feb 25 2026 Renaud Allard <renaud@allard.it> 0.3.7-1
- Initial packaging
