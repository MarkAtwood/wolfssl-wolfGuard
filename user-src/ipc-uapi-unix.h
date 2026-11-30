// SPDX-License-Identifier: MIT
/*
 * Copyright (C) 2015-2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 *
 * Portions Copyright (C) 2020-2026 wolfSSL Inc. <info@wolfssl.com>
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

/* Two directories, searched in this order.
 *
 * This tool has always looked in RUNSTATEDIR/wolfguard/. Every userspace
 * implementation of this protocol puts its socket in RUNSTATEDIR/wireguard/
 * instead: upstream wg(8) does, our wireguard-go fork does (ipc/uapi_unix.go,
 * where socketDirectory is a linker-overridable var defaulting to
 * /var/run/wireguard), and boringtun does (device/api.rs, SOCK_DIR, a const).
 *
 * So before this, wg-fips could not configure either of our own userspace
 * products. It would fail to find the socket, fall through to netlink, find the
 * TUN link the implementation had created, and report "Operation not
 * supported" because that link is not a wolfguard device. The error names
 * neither the socket nor the directory, which is why this took a diagnostic
 * cycle to see.
 *
 * wolfguard/ is searched first so an existing deployment keeps working, and
 * wireguard/ second so the Go and Rust implementations are reachable.
 */
#define SOCK_PATH RUNSTATEDIR "/wolfguard/"
#define SOCK_PATH_ALT RUNSTATEDIR "/wireguard/"

#define SOCK_SUFFIX ".sock"
/* Fill path with the socket for iface in dir, or return false if it will not
 * fit or iface is not a bare name.
 */
static bool sock_path_for(char *path, size_t path_size, const char *dir, const char *iface)
{
	int ret;

	if (strchr(iface, '/'))
		return false;
	ret = snprintf(path, path_size, "%s%s" SOCK_SUFFIX, dir, iface);
	return ret >= 0 && ret < (int)path_size;
}

static FILE *userspace_interface_file(const char *iface)
{
	struct stat sbuf;
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd = -1, ret;
	FILE *f = NULL;

	errno = EINVAL;
	if (strchr(iface, '/'))
		goto out;
	if (!sock_path_for(addr.sun_path, sizeof(addr.sun_path), SOCK_PATH, iface)) {
		errno = ENAMETOOLONG;
		goto out;
	}
	ret = stat(addr.sun_path, &sbuf);
	if (ret < 0) {
		/* Not ours; try where every userspace implementation puts it. */
		if (!sock_path_for(addr.sun_path, sizeof(addr.sun_path), SOCK_PATH_ALT, iface)) {
			errno = ENAMETOOLONG;
			goto out;
		}
		ret = stat(addr.sun_path, &sbuf);
	}
	if (ret < 0)
		goto out;
	errno = EBADF;
	if (!S_ISSOCK(sbuf.st_mode))
		goto out;

	ret = fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (ret < 0)
		goto out;

	ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	if (ret < 0) {
		if (errno == ECONNREFUSED) /* If the process is gone, we try to clean up the socket. */
			unlink(addr.sun_path);
		goto out;
	}
	f = fdopen(fd, "r+");
	if (f)
		errno = 0;
out:
	ret = -errno;
	if (ret) {
		if (fd >= 0)
			close(fd);
		errno = -ret;
		return NULL;
	}
	return f;
}

static bool userspace_has_wolfguard_interface(const char *iface)
{
	struct stat sbuf;
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd, ret;

	if (!sock_path_for(addr.sun_path, sizeof(addr.sun_path), SOCK_PATH, iface))
		return false;
	if (stat(addr.sun_path, &sbuf) < 0) {
		if (!sock_path_for(addr.sun_path, sizeof(addr.sun_path), SOCK_PATH_ALT, iface))
			return false;
		if (stat(addr.sun_path, &sbuf) < 0)
			return false;
	}
	if (!S_ISSOCK(sbuf.st_mode))
		return false;
	ret = fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (ret < 0)
		return false;
	ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	if (ret < 0 && errno == ECONNREFUSED) { /* If the process is gone, we try to clean up the socket. */
		close(fd);
		unlink(addr.sun_path);
		return false;
	}
	close(fd);
	return true;
}

static int userspace_get_wolfguard_interfaces(struct string_list *list)
{
	DIR *dir;
	struct dirent *ent;
	size_t len;
	char *end;
	int ret = 0;

	/* Both directories. An interface listed in either is ours to drive, and
	 * a missing directory is not an error: a box running only the kernel
	 * module has no wireguard/, and one running only a userspace
	 * implementation has no wolfguard/.
	 */
	for (unsigned int which = 0; which < 2; ++which) {
		dir = opendir(which ? SOCK_PATH_ALT : SOCK_PATH);
		if (!dir) {
			if (errno == ENOENT)
				continue;
			return -errno;
		}
		while ((ent = readdir(dir))) {
			len = strlen(ent->d_name);
			if (len <= strlen(SOCK_SUFFIX))
				continue;
			end = &ent->d_name[len - strlen(SOCK_SUFFIX)];
			if (strncmp(end, SOCK_SUFFIX, strlen(SOCK_SUFFIX)))
				continue;
			*end = '\0';
			if (!userspace_has_wolfguard_interface(ent->d_name))
				continue;
			ret = string_list_add(list, ent->d_name);
			if (ret < 0) {
				closedir(dir);
				return ret;
			}
		}
		closedir(dir);
	}
	return ret;
}
