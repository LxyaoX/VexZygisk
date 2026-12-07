#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

#include <limits.h>

#include <linux/un.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>

#include "logging.h"
#include "misc.h"
#include "socket_utils.h"

#include "daemon.h"

/* Bound daemon handshake I/O; cleared before handing companion sockets to modules. */
#define REZYGISKD_IO_TIMEOUT_SEC 3
#define REZYGISKD_MODULES_MAX 4096

static void set_socket_timeout(int fd, long seconds) {
  struct timeval tv = {
    .tv_sec = seconds,
    .tv_usec = 0
  };

  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int rezygiskd_connect(uint8_t retry, uint32_t retry_delay_us) {
  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };
  _Static_assert(sizeof(ZYGISK_CP_SOCKET) <= sizeof(addr.sun_path),
                 "the daemon socket path no longer fits sun_path");

  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ZYGISK_CP_SOCKET);

  for (uint8_t attempt = 0; attempt <= retry; attempt++) {
    int fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd == -1) {
      PLOGE("socket");

      return -1;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != -1) {
      set_socket_timeout(fd, REZYGISKD_IO_TIMEOUT_SEC);

      return fd;
    }

    PLOGE("connect (attempt %d of %d)", attempt + 1, retry + 1);

    close(fd);

    if (attempt == retry) break;

    usleep(retry_delay_us);
  }

  return -1;
}

#define safe_check(fn, what, ret_type)              \
  if ((fn) <= 0) {                                  \
    LOGE("Failed to " what " with VexZygiskd");     \
                                                    \
    close(fd);                                      \
                                                    \
    ret_type;                                       \
  }

#define safe_write(fn, name, ret_type) safe_check(fn, "write " name, ret_type)
#define safe_read(fn, name, ret_type)  safe_check(fn, "read " name, ret_type)

bool rezygiskd_zygote_injected(void) {
  int fd = rezygiskd_connect(20, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)ZygoteInjected), "ZygoteInjected action", return false);

  close(fd);

  return true;
}

uint32_t rezygiskd_get_process_flags(uid_t uid, const char *const process) {
  int fd = rezygiskd_connect(1, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return 0;

  uint8_t action = (uint8_t)GetProcessFlags;
  uint32_t uid_value = (uint32_t)uid;
  uint32_t name_len = process != NULL ? (uint32_t)strlen(process) : 0;

  struct iovec request[4] = {
    { .iov_base = &action, .iov_len = sizeof(action) },
    { .iov_base = &uid_value, .iov_len = sizeof(uid_value) },
    { .iov_base = &name_len, .iov_len = sizeof(name_len) },
    { .iov_base = (void *)process, .iov_len = name_len }
  };

  struct msghdr msg = {
    .msg_iov = request,
    .msg_iovlen = name_len > 0 ? 4 : 3
  };

  const size_t total = sizeof(action) + sizeof(uid_value) + sizeof(name_len) + name_len;
  ssize_t sent;
  do {
    sent = sendmsg(fd, &msg, MSG_NOSIGNAL);
  } while (sent == -1 && errno == EINTR);

  if (sent != (ssize_t)total) {
    LOGE("Failed to write GetProcessFlags with VexZygiskd");

    close(fd);

    return 0;
  }

  uint32_t res = 0;
  safe_read(read_uint32_t(fd, &res), "process flags", return 0);

  close(fd);

  return res;
}

static char *read_module_prop_name(const char *module_name) {
  static const char kNameTag[] = "name=";
  const size_t tag_len = sizeof(kNameTag) - 1;

  char module_path[PATH_MAX];
  int written = snprintf(module_path, sizeof(module_path), "/data/adb/modules/%s/module.prop", module_name);

  if (written < 0 || (size_t)written >= sizeof(module_path)) {
    LOGE("module name is too long for a prop path (%d bytes)", written);

    return NULL;
  }

  FILE *module_prop = fopen(module_path, "re");
  if (module_prop == NULL) {
    PLOGE("failed to open module prop file %s", module_path);

    return NULL;
  }

  char *name = NULL;
  char line[1024];

  while (fgets(line, sizeof(line), module_prop) != NULL) {
    if (strncmp(line, kNameTag, tag_len) != 0) continue;

    size_t value_len = strlen(line + tag_len);
    if (value_len == 0 || line[value_len + tag_len - 1] != '\n') {
      LOGE("Invalid module name in %s", module_path);

      break;
    }

    name = strndup(line + tag_len, value_len - 1);
    if (name == NULL) PLOGE("allocate memory for module name from %s", module_path);

    break;
  }

  if (name == NULL) LOGE("failed to read module name from %s", module_path);

  fclose(module_prop);

  return name;
}

void rezygiskd_get_info(struct rezygisk_info *info) {
  memset(info, 0, sizeof(*info));

  int fd = rezygiskd_connect(1, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return;

  info->running = true;

  safe_write(write_uint8_t(fd, (uint8_t)GetInfo), "GetInfo action", goto fail);

  uint32_t flags = 0;
  safe_read(read_uint32_t(fd, &flags), "info flags", goto fail);

#ifdef ROOT_IMPL_APATCH
  info->root_impl = ROOT_APATCH;
#else
  info->root_impl = ROOT_KERNELSU;
#endif

  uint32_t daemon_pid = 0;
  safe_read(read_uint32_t(fd, &daemon_pid), "pid", goto fail);
  info->pid = (pid_t)daemon_pid;

  size_t modules_count = 0;
  safe_read(read_size_t(fd, &modules_count), "modules count", goto fail);

  if (modules_count == 0) {
    close(fd);

    return;
  }

  if (modules_count > REZYGISKD_MODULES_MAX) {
    LOGE("module count %zu exceeds the protocol bound", modules_count);

    goto fail;
  }

  info->modules.modules = (char **)calloc(modules_count, sizeof(char *));
  if (!info->modules.modules) {
    PLOGE("allocating modules name memory");

    goto fail;
  }
  info->modules.modules_count = modules_count;

  for (size_t i = 0; i < info->modules.modules_count; i++) {
    char *module_name = read_string(fd);
    if (module_name == NULL) {
      PLOGE("reading module name");

      info->modules.modules_count = i;
      free_rezygisk_info(info);

      break;
    }

    info->modules.modules[i] = read_module_prop_name(module_name);
    free(module_name);

    if (info->modules.modules[i] == NULL) {
      info->modules.modules_count = i;
      free_rezygisk_info(info);

      break;
    }
  }

  close(fd);

  return;

fail:
  info->running = false;
  close(fd);
}

void free_rezygisk_info(struct rezygisk_info *info) {
  free_modules(&info->modules);
}

bool rezygiskd_read_modules(struct zygisk_modules *modules) {
  modules->modules = NULL;
  modules->modules_count = 0;

  int fd = rezygiskd_connect(1, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)ReadModules), "ReadModules action", return false);

  size_t len = 0;
  safe_read(read_size_t(fd, &len), "modules count", return false);

  if (len == 0) {
    close(fd);

    return true;
  }

  if (len > REZYGISKD_MODULES_MAX) {
    LOGE("modules count %zu exceeds the protocol bound", len);

    close(fd);

    return false;
  }

  modules->modules = calloc(len, sizeof(char *));
  if (!modules->modules) {
    PLOGE("allocating modules name memory");

    close(fd);

    return false;
  }
  modules->modules_count = len;

  for (size_t i = 0; i < len; i++) {
    char *lib_path = read_string(fd);
    if (!lib_path) {
      PLOGE("reading module lib_path");

      modules->modules_count = i;
      free_modules(modules);

      close(fd);

      return false;
    }

    modules->modules[i] = lib_path;
  }

  close(fd);

  return true;
}

void free_modules(struct zygisk_modules *modules) {
  for (size_t i = 0; i < modules->modules_count; i++) {
    free(modules->modules[i]);
  }

  free(modules->modules);
  modules->modules = NULL;
  modules->modules_count = 0;
}

int rezygiskd_connect_companion(size_t index) {
  int fd = rezygiskd_connect(1, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return -1;

  safe_write(write_uint8_t(fd, (uint8_t)RequestCompanionSocket), "RequestCompanionSocket action", return -1);
  safe_write(write_size_t(fd, index), "companion index", return -1);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "companion socket result", return -1);

  if (res == 1) {
    /* Hand the socket to the module without our handshake timeout. */
    set_socket_timeout(fd, 0);

    return fd;
  }

  close(fd);

  return -1;
}

int rezygiskd_get_module_dir(size_t index) {
  int fd = rezygiskd_connect(1, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return -1;

  safe_write(write_uint8_t(fd, (uint8_t)GetModuleDir), "GetModuleDir action", return -1);
  safe_write(write_size_t(fd, index), "module index", return -1);

  int dirfd = read_fd(fd);

  close(fd);

  return dirfd;
}

void rezygiskd_zygote_restart(void) {
  int fd = rezygiskd_connect(1, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return;

  safe_write(write_uint8_t(fd, (uint8_t)ZygoteRestart), "ZygoteRestart action", return);

  close(fd);
}

bool rezygiskd_update_mns(enum mount_namespace_state nms_state, char *buf, size_t buf_size) {
  int fd = rezygiskd_connect(1, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)UpdateMountNamespace), "UpdateMountNamespace action", return false);
  /* Raw syscall: a fresh fork's bionic pid cache may still hold the parent pid. */
  safe_write(write_uint32_t(fd, (uint32_t)syscall(__NR_getpid)), "pid", return false);
  safe_write(write_uint8_t(fd, (uint8_t)nms_state), "mount namespace state", return false);

  uint32_t target_pid = 0;
  safe_read(read_uint32_t(fd, &target_pid), "target pid", return false);

  uint32_t target_fd = 0;
  safe_read(read_uint32_t(fd, &target_fd), "target fd", return false);

  if (target_fd == 0) {
    LOGE("Failed to get target fd");

    close(fd);

    return false;
  }

  int written = snprintf(buf, buf_size, "/proc/%u/fd/%u", target_pid, target_fd);
  if (written < 0 || (size_t)written >= buf_size) {
    LOGE("the target fd path does not fit the caller's buffer");

    close(fd);

    return false;
  }

  close(fd);

  return true;
}

bool rezygiskd_remove_module(size_t index) {
  int fd = rezygiskd_connect(1, REZYGISKD_RETRY_DELAY_US);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)RemoveModule), "RemoveModule action", return false);
  safe_write(write_size_t(fd, index), "module index", return false);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "remove module result", return false);

  close(fd);

  return res == 1;
}

#undef safe_read
#undef safe_write
#undef safe_check
