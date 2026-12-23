/*
 * Test harness for probe.c packet builders and state machine.
 * Designed to run under valgrind for leak checking.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <arpa/inet.h>

#include "../neighbot.h"
#include "../db.h"
#include "../parse.h"
#include "../probe.h"

/* globals required by the linker */
struct config          cfg;
volatile sig_atomic_t  quit;
volatile sig_atomic_t  save;

/* the monotonic clock as probe.c sees it, moved by hand */
static time_t fake_now = 1000;

int
clock_gettime(clockid_t id, struct timespec *ts)
{
	(void)id;
	ts->tv_sec = fake_now;
	ts->tv_nsec = 0;
	return 0;
}

/* probes go nowhere */
int
pcap_inject(pcap_t *p, const void *buf, size_t size)
{
	(void)p; (void)buf;
	return (int)size;
}

/* stubs for symbols referenced by probe.c */
int capture_link_up(const char *iface)
{ (void)iface; return 1; }

static int own_ip;

int capture_is_own_fresh(int af, const uint8_t *ip, const uint8_t *mac,
    const char *iface)
{ (void)af; (void)ip; (void)mac; (void)iface; return own_ip; }

int capture_probe_src(const char *iface, int af, const uint8_t *target,
    uint8_t *src)
{ (void)iface; (void)af; (void)target; memset(src, 0, 16); return 0; }

static int moved_calls, multiple_calls;
static char moved_new_iface[32], moved_old_iface[32];

void handle_moved(int new_af, const uint8_t *new_ip, const char *new_iface,
    const uint8_t *mac, int old_af, const uint8_t *old_ip,
    const char *old_iface)
{ (void)new_af; (void)new_ip; (void)mac; (void)old_af; (void)old_ip;
  snprintf(moved_new_iface, sizeof(moved_new_iface), "%s", new_iface);
  snprintf(moved_old_iface, sizeof(moved_old_iface), "%s", old_iface);
  moved_calls++; }

void handle_multiple_ips(int af, const uint8_t *ip, const uint8_t *mac,
    int other_af, const uint8_t *other_ip, const char *iface)
{ (void)af; (void)ip; (void)mac; (void)other_af; (void)other_ip; (void)iface;
  multiple_calls++; }

#define ASSERT(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); \
		return 1; \
	} \
} while (0)

static int
test_build_arp_request(void)
{
	uint8_t buf[128];
	uint8_t src_mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
	uint8_t src_ip[4] = { 192, 168, 1, 10 };
	uint8_t target_ip[4] = { 192, 168, 1, 1 };
	int len;

	/* too small buffer */
	len = build_arp_request(buf, 10, src_mac, src_ip, target_ip);
	ASSERT(len == -1, "build_arp_request should fail on small buffer");

	len = build_arp_request(buf, sizeof(buf), src_mac, src_ip, target_ip);
	ASSERT(len == 42, "build_arp_request should return 42 bytes");

	/* Ethernet dst = broadcast */
	ASSERT(buf[0] == 0xff && buf[1] == 0xff && buf[2] == 0xff &&
	       buf[3] == 0xff && buf[4] == 0xff && buf[5] == 0xff,
	       "ARP dst should be broadcast");

	/* Ethernet src = local MAC */
	ASSERT(memcmp(buf + 6, src_mac, 6) == 0,
	       "ARP src should be local MAC");

	/* Ethertype = 0x0806 (ARP) */
	ASSERT(buf[12] == 0x08 && buf[13] == 0x06,
	       "ARP ethertype should be 0x0806");

	/* htype=1 */
	ASSERT(buf[14] == 0x00 && buf[15] == 0x01, "htype should be 1");
	/* ptype=0x0800 */
	ASSERT(buf[16] == 0x08 && buf[17] == 0x00, "ptype should be 0x0800");
	/* hlen=6 */
	ASSERT(buf[18] == 6, "hlen should be 6");
	/* plen=4 */
	ASSERT(buf[19] == 4, "plen should be 4");
	/* oper=1 (request) */
	ASSERT(buf[20] == 0x00 && buf[21] == 0x01, "oper should be 1");

	/* sender hardware address = local MAC */
	ASSERT(memcmp(buf + 22, src_mac, 6) == 0, "sha should be local MAC");

	/* sender protocol address = our address */
	ASSERT(memcmp(buf + 28, src_ip, 4) == 0, "spa should be source IP");

	/* target protocol address = 192.168.1.1 */
	ASSERT(memcmp(buf + 38, target_ip, 4) == 0,
	       "tpa should be target IP");

	printf("  build_arp_request: ok\n");
	return 0;
}

static int
test_icmp6_checksum(void)
{
	/* Known NDP NS: src=::, dst=ff02::1:ff00:1, ICMPv6 NS for 2001:db8::1 */
	uint8_t src6[16] = { 0 };
	uint8_t dst6[16] = {
		0xff, 0x02, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0x01, 0xff, 0x00, 0x00, 0x01
	};
	/* ICMPv6 NS: type=135, code=0, cksum=0, reserved=0, target=2001:db8::1 */
	uint8_t icmp[24] = { 0 };
	icmp[0] = 135;
	icmp[8] = 0x20; icmp[9] = 0x01; icmp[10] = 0x0d; icmp[11] = 0xb8;
	icmp[23] = 0x01;

	uint16_t cksum = icmp6_checksum(src6, dst6, icmp, 24);

	/* verify it is nonzero (valid checksum) */
	ASSERT(cksum != 0, "ICMPv6 checksum should be nonzero");

	/* verify: re-insert checksum and recompute. should get 0 */
	icmp[2] = (uint8_t)(cksum >> 8);
	icmp[3] = (uint8_t)(cksum & 0xff);
	uint16_t verify = icmp6_checksum(src6, dst6, icmp, 24);
	ASSERT(verify == 0, "ICMPv6 checksum verification should yield 0");

	printf("  icmp6_checksum: ok\n");
	return 0;
}

static int
test_build_ndp_ns(void)
{
	uint8_t buf[128];
	uint8_t src_mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
	uint8_t unspec[16] = { 0 };
	uint8_t target_ip6[16] = {
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0x01
	};
	int len;

	/* too small buffer */
	len = build_ndp_ns(buf, 10, src_mac, unspec, target_ip6);
	ASSERT(len == -1, "build_ndp_ns should fail on small buffer");

	len = build_ndp_ns(buf, sizeof(buf), src_mac, unspec, target_ip6);
	ASSERT(len == 78, "build_ndp_ns should return 78 bytes");

	/* Ethernet dst = solicited-node multicast MAC: 33:33:ff:00:00:01 */
	ASSERT(buf[0] == 0x33 && buf[1] == 0x33 && buf[2] == 0xff,
	       "NDP dst should start with 33:33:ff");
	ASSERT(buf[3] == target_ip6[13] && buf[4] == target_ip6[14] &&
	       buf[5] == target_ip6[15],
	       "NDP dst last 3 bytes should match target");

	/* Ethernet src = local MAC */
	ASSERT(memcmp(buf + 6, src_mac, 6) == 0,
	       "NDP src should be local MAC");

	/* Ethertype = 0x86dd (IPv6) */
	ASSERT(buf[12] == 0x86 && buf[13] == 0xdd,
	       "NDP ethertype should be 0x86dd");

	/* IPv6 version = 6 */
	ASSERT((buf[14] >> 4) == 6, "IPv6 version should be 6");

	/* payload length = 24 */
	ASSERT(buf[18] == 0x00 && buf[19] == 24,
	       "IPv6 payload length should be 24");

	/* next header = ICMPv6 (58) */
	ASSERT(buf[20] == 58, "next header should be ICMPv6");

	/* hop limit = 255 */
	ASSERT(buf[21] == 255, "hop limit should be 255");

	/* ICMPv6 NS type = 135 */
	ASSERT(buf[54] == 135, "ICMPv6 type should be 135 (NS)");

	/* target address */
	ASSERT(memcmp(buf + 62, target_ip6, 16) == 0,
	       "NS target should be target IP");

	/* verify checksum: extract and re-verify */
	uint8_t src_ip6[16] = { 0 };   /* :: */
	uint8_t sol_mc[16] = { 0 };
	sol_mc[0] = 0xff; sol_mc[1] = 0x02;
	sol_mc[11] = 0x01; sol_mc[12] = 0xff;
	sol_mc[13] = target_ip6[13];
	sol_mc[14] = target_ip6[14];
	sol_mc[15] = target_ip6[15];

	uint16_t verify = icmp6_checksum(src_ip6, sol_mc, buf + 54, 24);
	ASSERT(verify == 0, "NDP NS checksum should verify to 0");

	printf("  build_ndp_ns: ok\n");
	return 0;
}

static int
test_build_ndp_ns_src(void)
{
	uint8_t buf[128];
	uint8_t src_mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
	uint8_t src_ip6[16] = {
		0xfe, 0x80, 0, 0, 0, 0, 0, 0,
		0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55
	};
	uint8_t target_ip6[16] = {
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0x12, 0x3f, 0x88
	};
	/* the whole frame, with a checksum that icmp6_checksum() did not
	 * work out: the test frames of the parser get theirs from it too.
	 * The sum of these addresses carries twice. */
	static const uint8_t want[86] = {
		0x33, 0x33, 0xff, 0x12, 0x3f, 0x88,     /* Ethernet */
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x86, 0xdd,
		0x60, 0, 0, 0, 0, 32, 58, 255,          /* IPv6 */
		0xfe, 0x80, 0, 0, 0, 0, 0, 0,
		0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55,
		0xff, 0x02, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0x01, 0xff, 0x12, 0x3f, 0x88,
		135, 0, 0xff, 0xfd, 0, 0, 0, 0,         /* NS */
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0x12, 0x3f, 0x88,
		1, 1, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55
	};
	int len;

	len = build_ndp_ns(buf, 85, src_mac, src_ip6, target_ip6);
	ASSERT(len == -1, "NS with option should not fit 85 bytes");

	len = build_ndp_ns(buf, sizeof(buf), src_mac, src_ip6, target_ip6);
	ASSERT(len == 86, "NS with source should be 86 bytes");
	ASSERT(memcmp(buf, want, sizeof(want)) == 0,
	       "NS with source should be the frame hosts answer");

	printf("  build_ndp_ns_src: ok\n");
	return 0;
}

static int
test_probe_schedule(void)
{
	uint8_t ip[4] = { 192, 168, 1, 1 };
	uint8_t mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
	uint8_t new_ip[4] = { 192, 168, 1, 2 };

	probe_reset();

	/* schedule one probe */
	ASSERT(probe_schedule(AF_INET, ip, mac, AF_INET, new_ip, "eth0",
	    "eth0") == 1, "a probe should be scheduled");

	/* duplicate should be silently ignored (no crash, no second slot) */
	ASSERT(probe_schedule(AF_INET, ip, mac, AF_INET, new_ip, "eth0",
	    "eth0") == 1, "a duplicate probe should count as scheduled");

	/* fill all remaining slots */
	for (int i = 1; i < PROBE_MAX_SLOTS; i++) {
		uint8_t ip2[4] = { 10, 0, 0, (uint8_t)i };
		ASSERT(probe_schedule(AF_INET, ip2, mac, AF_INET, new_ip,
		    "eth0", "eth0") == 1, "the duplicate took a slot");
	}

	/* 33rd should fail (logged as "no free slots") but not crash */
	{
		uint8_t ip3[4] = { 10, 1, 0, 1 };
		ASSERT(probe_schedule(AF_INET, ip3, mac, AF_INET, new_ip,
		    "eth0", "eth0") == 0, "no slot should be left");
	}

	probe_reset();
	printf("  probe_schedule: ok\n");
	return 0;
}

static int
test_probe_mark_seen(void)
{
	uint8_t ip[4] = { 192, 168, 1, 1 };
	uint8_t mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
	uint8_t new_ip[4] = { 192, 168, 1, 2 };
	uint8_t other_mac[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
	struct iface ifp;

	memset(&ifp, 0, sizeof(ifp));
	snprintf(ifp.name, sizeof(ifp.name), "eth0");
	ifp.handle = pcap_open_dead(DLT_EN10MB, 65535);
	ASSERT(ifp.handle != NULL, "pcap_open_dead failed");

	probe_reset();
	moved_calls = multiple_calls = 0;

	/* the station answers, before or after another MAC does */
	probe_schedule(AF_INET, ip, mac, AF_INET, new_ip, "eth0", "eth0");
	probe_mark_seen(AF_INET, ip, other_mac, "eth0");
	probe_tick(&ifp, 1);
	ASSERT(moved_calls == 0 && multiple_calls == 0,
	       "the answer of another MAC should not resolve a probe");
	probe_mark_seen(AF_INET, ip, mac, "eth0");
	probe_tick(&ifp, 1);
	ASSERT(moved_calls == 0 && multiple_calls == 1,
	       "answered probe should report multiple IPs");

	/* The same IP in use on another link is unrelated: the station did
	 * not answer. The move is reported on the interface where the new
	 * IP was seen, and names the one where the old IP was probed. */
	probe_schedule(AF_INET, ip, mac, AF_INET, new_ip, "eth1", "eth0");
	for (int i = 0; i <= PROBE_MAX_TRIES; i++) {
		ASSERT(moved_calls == 0, "a move should wait for each try");
		probe_mark_seen(AF_INET, ip, other_mac, "eth0");
		probe_mark_seen(AF_INET, ip, mac, "eth1");
		probe_tick(&ifp, 1);
		fake_now += PROBE_TIMEOUT;
	}
	ASSERT(moved_calls == 1 && multiple_calls == 1,
	       "an address taken over should be reported as moved");
	ASSERT(strcmp(moved_new_iface, "eth1") == 0 &&
	       strcmp(moved_old_iface, "eth0") == 0,
	       "a move should name the interface of each address");

	/* a probe that is over is not reported again, and one whose
	 * interface is gone is dropped without a report */
	probe_tick(&ifp, 1);
	probe_schedule(AF_INET, ip, mac, AF_INET, new_ip, "eth0", "eth0");
	probe_tick(NULL, 0);
	ASSERT(moved_calls == 1 && multiple_calls == 1,
	       "a finished or cancelled probe should not be reported");

	pcap_close(ifp.handle);
	probe_reset();
	printf("  probe_mark_seen: ok\n");
	return 0;
}

/* An address that no longer answers its probes has moved, unless the
 * host took it itself since it last read its addresses: the host never
 * answers the probes it sends. */
static int
test_probe_own_address(void)
{
	uint8_t ip[4] = { 192, 168, 1, 50 };
	uint8_t new_ip[4] = { 192, 168, 1, 51 };
	uint8_t mac[6] = { 0x00, 0x00, 0x5e, 0x00, 0x01, 0x01 };
	struct iface ifp;

	memset(&ifp, 0, sizeof(ifp));
	snprintf(ifp.name, sizeof(ifp.name), "eth0");
	ifp.handle = pcap_open_dead(DLT_EN10MB, 65535);
	ASSERT(ifp.handle != NULL, "pcap_open_dead failed");

	for (int own = 0; own < 2; own++) {
		probe_reset();
		moved_calls = 0;
		own_ip = own;
		probe_schedule(AF_INET, ip, mac, AF_INET, new_ip, "eth0",
		    "eth0");
		/* each try, then the timeout of the last one */
		for (int i = 0; i <= PROBE_MAX_TRIES; i++) {
			probe_tick(&ifp, 1);
			fake_now += PROBE_TIMEOUT;
		}
		ASSERT(moved_calls == !own, own ?
		    "an address of the host should not be reported as moved" :
		    "an unanswered probe should report a move");
	}

	own_ip = 0;
	pcap_close(ifp.handle);
	probe_reset();
	printf("  probe_own_address: ok\n");
	return 0;
}

int
main(void)
{
	int rc = 0;

	cfg.quiet = 1;
	cfg.probe = 1;
	db_init();

	printf("test_probe:\n");
	rc |= test_build_arp_request();
	rc |= test_icmp6_checksum();
	rc |= test_build_ndp_ns();
	rc |= test_build_ndp_ns_src();
	rc |= test_probe_schedule();
	rc |= test_probe_mark_seen();
	rc |= test_probe_own_address();

	db_free();

	if (rc == 0)
		printf("test_probe: all tests passed\n");
	return rc;
}
