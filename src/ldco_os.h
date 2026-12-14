/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — the few socket calls udco and socket.c make, for POSIX and
 * Winsock
 *
 * A socket is an int everywhere, as in the API.  On failure the calls
 * return -1 with errno set, from WSAGetLastError() on Windows, so callers
 * read errno either way.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#ifndef LDCO_OS_H
#define LDCO_OS_H

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <basetsd.h>

typedef SSIZE_T ssize_t;
typedef USHORT in_port_t;

/* What happened on a socket, in epoll's bits */
#define EPOLLIN 0x001
#define EPOLLOUT 0x004
#define EPOLLERR 0x008
#define EPOLLHUP 0x010

/* Winsock reports a socket readable once, not until it is read */
#define OS_READ_ONCE 1

/* for bind(): Windows' SO_REUSEADDR lets another socket take a port in use */
#define OS_SO_BIND SO_EXCLUSIVEADDRUSE

#ifndef IFNAMSIZ
#define IFNAMSIZ 256
#endif

static inline SOCKET os_sock(int fd)
{
	return (SOCKET)(uintptr_t)(unsigned int)fd;
}

static inline int os_errno(int wsa)
{
	switch (wsa) {
	case WSAEWOULDBLOCK:
		return EWOULDBLOCK;
	case WSAEINTR:
		return EINTR;
	case WSAEINPROGRESS:
		return EINPROGRESS;
	case WSAECONNABORTED:
		return ECONNABORTED;
	case WSAECONNRESET:
		return ECONNRESET;
	case WSAECONNREFUSED:
		return ECONNREFUSED;
	case WSAEMFILE:
		return EMFILE;
	case WSAENOBUFS:
		return ENOBUFS;
	case WSAEMSGSIZE:
		return EMSGSIZE;
	case WSAEADDRINUSE:
		return EADDRINUSE;
	case WSAEADDRNOTAVAIL:
		return EADDRNOTAVAIL;
	case WSAEAFNOSUPPORT:
		return EAFNOSUPPORT;
	case WSAENETUNREACH:
		return ENETUNREACH;
	case WSAEHOSTUNREACH:
		return EHOSTUNREACH;
	case WSAETIMEDOUT:
		return ETIMEDOUT;
	case WSAENOTCONN:
		return ENOTCONN;
	case WSAEACCES:
		return EACCES;
	case WSAEINVAL:
		return EINVAL;
	case WSAENOTSOCK:
		return EBADF;
	default:
		return EIO;
	}
}

static inline int os_fail(void)
{
	errno = os_errno(WSAGetLastError());
	return -1;
}

/* A socket fits an int in practice; refuse one that does not */
static inline int os_adopt(SOCKET s)
{
	if (s == INVALID_SOCKET)
		return os_fail();
	if (s > INT_MAX) {
		closesocket(s);
		errno = EMFILE;
		return -1;
	}
	SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
	return (int)s;
}

static inline int os_socket(int family, int type, int nonblock)
{
	int fd = os_adopt(WSASocketW(family, type, 0, NULL, 0,
				     WSA_FLAG_OVERLAPPED |
					     WSA_FLAG_NO_HANDLE_INHERIT));
	u_long on = 1;

	if (fd >= 0 && nonblock)
		ioctlsocket(os_sock(fd), FIONBIO, &on);
	return fd;
}

static inline int os_close(int fd)
{
	return closesocket(os_sock(fd)) == 0 ? 0 : os_fail();
}

static inline int os_setsockopt(int fd, int level, int opt, const void *v,
				int len)
{
	return setsockopt(os_sock(fd), level, opt, v, len) == 0 ? 0 :
								  os_fail();
}

static inline int os_getsockopt(int fd, int level, int opt, void *v,
				socklen_t *len)
{
	return getsockopt(os_sock(fd), level, opt, v, len) == 0 ? 0 :
								  os_fail();
}

static inline int os_bind(int fd, const struct sockaddr *sa, socklen_t len)
{
	return bind(os_sock(fd), sa, len) == 0 ? 0 : os_fail();
}

static inline int os_listen(int fd, int backlog)
{
	return listen(os_sock(fd), backlog) == 0 ? 0 : os_fail();
}

static inline int os_getsockname(int fd, struct sockaddr *sa, socklen_t *len)
{
	return getsockname(os_sock(fd), sa, len) == 0 ? 0 : os_fail();
}

static inline int os_connect(int fd, const struct sockaddr *sa, socklen_t len)
{
	if (connect(os_sock(fd), sa, len) == 0)
		return 0;
	os_fail();
	if (errno == EWOULDBLOCK)
		errno = EINPROGRESS;
	return -1;
}

static inline int os_accept(int fd, struct sockaddr *sa, socklen_t *len)
{
	return os_adopt(accept(os_sock(fd), sa, len));
}

static inline ssize_t os_send(int fd, const void *buf, size_t len)
{
	int n = send(os_sock(fd), buf, len > INT_MAX ? INT_MAX : (int)len, 0);

	return n == SOCKET_ERROR ? os_fail() : n;
}

static inline ssize_t os_recv(int fd, void *buf, size_t len)
{
	int n = recv(os_sock(fd), buf, len > INT_MAX ? INT_MAX : (int)len, 0);

	return n == SOCKET_ERROR ? os_fail() : n;
}

/* Where to send to @dst from a socket of @family: Winsock sends to an
 * IPv4 address from a dual-stack socket only as IPv4-mapped, built in @m6
 */
static inline const struct sockaddr *os_dst(int family,
					    const struct sockaddr *dst,
					    socklen_t *dstlen,
					    struct sockaddr_in6 *m6)
{
	if (family == AF_INET6 && dst->sa_family == AF_INET &&
	    *dstlen >= (socklen_t)sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *s4 = (const struct sockaddr_in *)dst;

		memset(m6, 0, sizeof(*m6));
		m6->sin6_family = AF_INET6;
		m6->sin6_port = s4->sin_port;
		m6->sin6_addr.s6_addr[10] = 0xff;
		m6->sin6_addr.s6_addr[11] = 0xff;
		memcpy(&m6->sin6_addr.s6_addr[12], &s4->sin_addr, 4);
		*dstlen = sizeof(*m6);
		return (const struct sockaddr *)m6;
	}
	return dst;
}

/* @family is the socket's, see os_dst() */
static inline ssize_t os_sendto(int fd, int family, const void *buf,
				size_t len, const struct sockaddr *dst,
				socklen_t dstlen)
{
	struct sockaddr_in6 m6;

	dst = os_dst(family, dst, &dstlen, &m6);

	int n = sendto(os_sock(fd), buf, len > INT_MAX ? INT_MAX : (int)len, 0,
		       dst, dstlen);

	return n == SOCKET_ERROR ? os_fail() : n;
}

static inline ssize_t os_recvfrom(int fd, void *buf, size_t len,
				  struct sockaddr *src, socklen_t *srclen)
{
	int n = recvfrom(os_sock(fd), buf, len > INT_MAX ? INT_MAX : (int)len,
			 0, src, srclen);

	return n == SOCKET_ERROR ? os_fail() : n;
}

/* Milliseconds since boot, sleep included */
static inline int64_t os_now_ms(void)
{
	return (int64_t)GetTickCount64();
}

#else /* !_WIN32 */

#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define OS_READ_ONCE 0

/* for bind(): a listener may bind while old connections linger */
#define OS_SO_BIND SO_REUSEADDR

static inline int os_socket(int family, int type, int nonblock)
{
	return socket(family,
		      type | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0), 0);
}

static inline int os_close(int fd)
{
	return close(fd);
}

static inline int os_setsockopt(int fd, int level, int opt, const void *v,
				int len)
{
	return setsockopt(fd, level, opt, v, (socklen_t)len);
}

static inline int os_getsockopt(int fd, int level, int opt, void *v,
				socklen_t *len)
{
	return getsockopt(fd, level, opt, v, len);
}

static inline int os_bind(int fd, const struct sockaddr *sa, socklen_t len)
{
	return bind(fd, sa, len);
}

static inline int os_listen(int fd, int backlog)
{
	return listen(fd, backlog);
}

static inline int os_getsockname(int fd, struct sockaddr *sa, socklen_t *len)
{
	return getsockname(fd, sa, len);
}

static inline int os_connect(int fd, const struct sockaddr *sa, socklen_t len)
{
	return connect(fd, sa, len);
}

static inline int os_accept(int fd, struct sockaddr *sa, socklen_t *len)
{
	return accept4(fd, sa, len, SOCK_NONBLOCK | SOCK_CLOEXEC);
}

static inline ssize_t os_send(int fd, const void *buf, size_t len)
{
	return send(fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
}

static inline ssize_t os_recv(int fd, void *buf, size_t len)
{
	return recv(fd, buf, len, MSG_DONTWAIT);
}

/* Linux takes IPv4 addresses on dual-stack sockets as they are */
static inline const struct sockaddr *os_dst(int family,
					    const struct sockaddr *dst,
					    socklen_t *dstlen,
					    struct sockaddr_in6 *m6)
{
	(void)family;
	(void)dstlen;
	(void)m6;
	return dst;
}

static inline ssize_t os_sendto(int fd, int family, const void *buf,
				size_t len, const struct sockaddr *dst,
				socklen_t dstlen)
{
	(void)family; /* Linux takes IPv4 addresses on dual-stack sockets */
	return sendto(fd, buf, len, 0, dst, dstlen);
}

static inline ssize_t os_recvfrom(int fd, void *buf, size_t len,
				  struct sockaddr *src, socklen_t *srclen)
{
	return recvfrom(fd, buf, len, MSG_DONTWAIT, src, srclen);
}

/* Milliseconds since boot, suspend included */
static inline int64_t os_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_BOOTTIME, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#endif /* _WIN32 */

#endif /* LDCO_OS_H */
