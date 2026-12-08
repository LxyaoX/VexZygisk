#ifndef REZYGISK_SOCKET_PROTOCOL_H
#define REZYGISK_SOCKET_PROTOCOL_H

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>

/* Shared wire protocol for loader and daemon; callers log their own errors. */

union cmsg_buffer {
  struct cmsghdr header;
  char control[CMSG_SPACE(sizeof(int))];
};

/* Retry only EINTR; EAGAIN means the socket timeout expired and must fail. */
static inline ssize_t write_loop(int fd, const void *buf, size_t count) {
  const char *data = (const char *)buf;
  size_t written = 0;

  while (written < count) {
    ssize_t ret = send(fd, data + written, count - written, MSG_NOSIGNAL);
    if (ret == -1) {
      if (errno != EINTR) return -1;

      continue;
    }

    if (ret == 0) return (ssize_t)written;

    written += (size_t)ret;
  }

  return (ssize_t)written;
}

static inline ssize_t read_loop(int fd, void *buf, size_t count) {
  char *data = (char *)buf;
  size_t read_bytes = 0;

  while (read_bytes < count) {
    ssize_t ret = read(fd, data + read_bytes, count - read_bytes);
    if (ret == -1) {
      if (errno != EINTR) return -1;

      continue;
    }

    if (ret == 0) return (ssize_t)read_bytes;

    read_bytes += (size_t)ret;
  }

  return (ssize_t)read_bytes;
}

static inline ssize_t write_fd(int fd, int sendfd) {
  union cmsg_buffer cmsgbuf;
  memset(&cmsgbuf, 0, sizeof(cmsgbuf));
  char buf[1] = { 0 };

  struct iovec iov = {
    .iov_base = buf,
    .iov_len = sizeof(buf)
  };

  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf.control,
    .msg_controllen = sizeof(cmsgbuf.control)
  };

  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;

  memcpy(CMSG_DATA(cmsg), &sendfd, sizeof(int));

  ssize_t ret;
  do {
    ret = sendmsg(fd, &msg, MSG_NOSIGNAL);
  } while (ret == -1 && errno == EINTR);

  return ret;
}

static inline int read_fd(int fd) {
  union cmsg_buffer cmsgbuf;
  memset(&cmsgbuf, 0, sizeof(cmsgbuf));
  char buf[1] = { 0 };

  struct iovec iov = {
    .iov_base = buf,
    .iov_len = sizeof(buf)
  };

  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf.control,
    .msg_controllen = sizeof(cmsgbuf.control)
  };

  ssize_t ret;
  do {
    ret = recvmsg(fd, &msg, MSG_WAITALL | MSG_CMSG_CLOEXEC);
  } while (ret == -1 && errno == EINTR);

  if (ret <= 0) return -1;

  if (msg.msg_flags & MSG_CTRUNC) {
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
      if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
          cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
        int leaked_fd = -1;
        memcpy(&leaked_fd, CMSG_DATA(cmsg), sizeof(int));
        if (leaked_fd >= 0) close(leaked_fd);
      }
    }

    return -1;
  }

  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
      continue;
    }

    int sendfd = -1;
    memcpy(&sendfd, CMSG_DATA(cmsg), sizeof(int));

    return sendfd;
  }

  return -1;
}

static inline ssize_t write_uint8_t(int fd, uint8_t val) {
  return write_loop(fd, &val, sizeof(val));
}

static inline ssize_t read_uint8_t(int fd, uint8_t *val) {
  return read_loop(fd, val, sizeof(*val));
}

static inline ssize_t write_uint32_t(int fd, uint32_t val) {
  return write_loop(fd, &val, sizeof(val));
}

static inline ssize_t read_uint32_t(int fd, uint32_t *val) {
  return read_loop(fd, val, sizeof(*val));
}

/* Counts and indices use fixed-width uint32_t on the wire across ABIs. */
static inline ssize_t write_size_t(int fd, size_t val) {
  if ((uint64_t)val > (uint64_t)UINT32_MAX) return -1;

  uint32_t wire = (uint32_t)val;

  return write_loop(fd, &wire, sizeof(wire));
}

static inline ssize_t read_size_t(int fd, size_t *val) {
  uint32_t wire = 0;
  ssize_t read_bytes = read_loop(fd, &wire, sizeof(wire));

  if (read_bytes == (ssize_t)sizeof(wire) && val != NULL) *val = wire;

  return read_bytes;
}

/* Length-prefixed string (uint32_t byte count, no NUL terminator). */
static inline ssize_t write_string(int fd, const char *str) {
  size_t str_len = str != NULL ? strlen(str) : 0;

  if (str_len > UINT32_MAX) return -1;

  uint32_t wire_len = (uint32_t)str_len;

  if (write_loop(fd, &wire_len, sizeof(wire_len)) != (ssize_t)sizeof(wire_len)) return -1;

  if (str_len == 0) return 0;

  return write_loop(fd, str, str_len) == (ssize_t)str_len ? (ssize_t)str_len : -1;
}

#endif /* REZYGISK_SOCKET_PROTOCOL_H */
