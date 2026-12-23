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

#ifndef CAPTURE_H
#define CAPTURE_H

#include <pcap.h>
#include <stdint.h>

struct iface {
	char        name[32];
	unsigned    index;	/* the interface the capture is bound to */
	pcap_t     *handle;
	int         fd;
	uint8_t     local_mac[6];
};

int  capture_open_all(struct iface *ifaces, int max);
void capture_close_all(struct iface *ifaces, int count);
void capture_refresh_addrs(struct iface *ifaces, int count);
int  capture_is_local(const char *iface, int af, const uint8_t *ip);
int  capture_is_local_fresh(const char *iface, int af, const uint8_t *ip);
int  capture_link_up(const char *iface);
int  capture_is_local_any(int af, const uint8_t *ip);
int  capture_prefix_configured(const char *iface, int af,
                               const uint8_t *prefix, int prefix_len);
int  capture_is_own_fresh(int af, const uint8_t *ip, const uint8_t *mac,
                          const char *iface);
int  capture_is_bcast(const char *iface, const uint8_t *ip);
int  capture_add_subnet(const char *iface, int af,
                        const uint8_t *addr, const uint8_t *mask, int upper);
void capture_reset_subnets(void);
void capture_add_own_ip(const char *iface, int af, const uint8_t *ip,
                        int upper);
void capture_add_own_mac(const uint8_t *mac);
int  capture_probe_src(const char *iface, int af, const uint8_t *target,
                       uint8_t *src);
void capture_reset_own_ips(void);

/*
 * Register, refresh, or withdraw a prefix learned from a Router
 * Advertisement. Returns 1 if newly added (evicting the entry closest
 * to expiry when the table is full), 0 if refreshed, 2 if a
 * zero-lifetime advertisement withdrew a matching prefix, and -1 on an
 * invalid prefix length or nothing to withdraw. With keep_longer, a
 * refresh never shortens the lifetime a live entry has.
 */
int  capture_add_learned_subnet(const char *iface, int af,
                                const uint8_t *addr, int prefix_len,
                                uint32_t lifetime_sec, int keep_longer);
void capture_forget_learned(const char *iface);
void capture_reset_learned_subnets(void);

#if defined(__linux__)
int  capture_parse_vlan_parents(const char *path,
                                char parents[][32], int max);
#endif

#endif
