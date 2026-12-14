/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — udco's tun on Windows: an ovpn-dco-win device in packet mode
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#ifndef UDCO_TUN_WIN_H
#define UDCO_TUN_WIN_H

#include <stddef.h>
#include <stdint.h>

#include <windows.h>

/* Reads kept in flight */
#define PKT_READS 4

struct pkt_dev;

/* Put @dev in packet mode and post the reads.  Takes @dev, also on
 * failure.  Returns NULL with errno set: what SET_MODE gave, such as
 * EALREADY if the device's mode is set
 */
struct pkt_dev *pkt_open(HANDLE dev);
void pkt_close(struct pkt_dev *d);
/* False once the device failed: no more packets either way */
int pkt_alive(const struct pkt_dev *d);
/* The next packet from the OS into @buf: its length, or 0 if none waits */
size_t pkt_read(struct pkt_dev *d, uint8_t *buf, size_t cap);
/* Queue one packet for the OS: 0, or a negative errno */
int pkt_write(struct pkt_dev *d, const uint8_t *pkt, size_t len);
/* Hand the queued packets to the OS */
void pkt_flush(struct pkt_dev *d);
/* The event the reads signal, if @max allows: how many */
int pkt_handles(const struct pkt_dev *d, HANDLE *h, int max);

#endif /* UDCO_TUN_WIN_H */
