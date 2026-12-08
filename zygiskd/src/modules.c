#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <linux/limits.h>
#include <unistd.h>

#include "constants.h"
#include "zygisk_paths.h"
#include "root_impl/common.h"
#include "utils.h"
#include "zygiskd_internal.h"

#define ARCH_STR "arm64-v8a"

/* INFO: The paths inside a module's directory, built in one place. The daemon
         composes them in eight, and a suffix that changes on one side while
         another keeps the old spelling means a module is loaded from one path
         while its marker is probed for at a different one. Every caller passes
         a PATH_MAX buffer. */
void module_dir_path(char *out, size_t size, const char *name) {
  snprintf(out, size, "%s/%s", ZYGISK_MODULES_DIR, name);
}

static void module_file_path(char *out, size_t size, const char *name, const char *leaf) {
  snprintf(out, size, "%s/%s/%s", ZYGISK_MODULES_DIR, name, leaf);
}

void module_lib_path(char *out, size_t size, const char *name) {
  snprintf(out, size, "%s/%s/zygisk/%s.so", ZYGISK_MODULES_DIR, name, ARCH_STR);
}

/* INFO: One datagram's worth of the controller protocol, built field by
         field and sent whole.

         The controller socket is a datagram socket, and a datagram is the
         only unit it delivers indivisibly. The records this builds used to
         be sent one field per sendto, which put the message's atomicity at
         the mercy of the receiver's wakeup timing: a reader that woke
         between two fields read a half-record and then parsed the next
         datagram's first byte as a command. One datagram per record closes
         that by construction. */
#define CONTROLLER_DGRAM_MAX 4096

struct controller_dgram {
  uint8_t bytes[CONTROLLER_DGRAM_MAX];
  size_t len;
};

static bool controller_dgram_put_u8(struct controller_dgram *restrict dgram, uint8_t value) {
  if (dgram->len + sizeof(value) > sizeof(dgram->bytes)) return false;

  dgram->bytes[dgram->len] = value;
  dgram->len += sizeof(value);

  return true;
}

static bool controller_dgram_put_u32(struct controller_dgram *restrict dgram, uint32_t value) {
  if (dgram->len + sizeof(value) > sizeof(dgram->bytes)) return false;

  memcpy(&dgram->bytes[dgram->len], &value, sizeof(value));
  dgram->len += sizeof(value);

  return true;
}

static bool controller_dgram_put_bytes(struct controller_dgram *restrict dgram, const void *restrict data, size_t len) {
  if (len > sizeof(dgram->bytes) || dgram->len + len > sizeof(dgram->bytes)) return false;

  memcpy(&dgram->bytes[dgram->len], data, len);
  dgram->len += len;

  return true;
}

/* INFO: A length-prefixed string, the same framing the reader takes apart. */
static bool controller_dgram_put_string(struct controller_dgram *restrict dgram, const char *restrict str) {
  size_t len = strlen(str);

  return controller_dgram_put_u32(dgram, (uint32_t)len) && controller_dgram_put_bytes(dgram, str, len);
}

static void controller_dgram_send(const struct controller_dgram *restrict dgram) {
  unix_datagram_sendto(ZYGISK_CONTROLLER_SOCKET, dgram->bytes, dgram->len);
}

/* INFO: An entry that cannot be built whole is announced as an empty classic
         entry instead: the count the SET_INFO record promised has to be met
         with something the reader can walk, and a datagram that stops
         mid-field is exactly the desync the one-record-one-datagram rule
         exists to prevent. */
static void send_minimal_module_entry(void) {
  struct controller_dgram dgram = { .len = 0 };

  controller_dgram_put_u8(&dgram, DAEMON_MODULE_ENTRY);
  controller_dgram_put_string(&dgram, "");

  controller_dgram_send(&dgram);
}

/* INFO: A standard Zygisk module entry. */
static void send_module_info(const char *name) {
  struct controller_dgram dgram = { .len = 0 };

  if (!controller_dgram_put_u8(&dgram, DAEMON_MODULE_ENTRY) ||
      !controller_dgram_put_string(&dgram, name)) {
    LOGE("The module entry for \"%s\" does not fit one datagram", name);

    send_minimal_module_entry();

    return;
  }

  controller_dgram_send(&dgram);
}

/* INFO: Declared here because load_modules bails out through it, and it is
         defined further down where the rest of the context handling lives. */

void load_modules(struct Context *restrict context) {
  context->len = 0;
  context->modules = NULL;

  DIR *dir = opendir(ZYGISK_MODULES_DIR);
  if (dir == NULL) {
    LOGE("Failed opening modules directory: %s.", ZYGISK_MODULES_DIR);

    return;
  }

  LOGI("Loading modules for architecture: " ARCH_STR);

  size_t cap = 0;
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    /* INFO: Some filesystems (fuse, certain overlays) report DT_UNKNOWN, and
             skipping those would silently drop every module, so the type is
             only used to rule out what is definitely not a directory. */
    if (entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN) continue;
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0 || strcmp(entry->d_name, ZYGISK_MODULE_ID) == 0) continue;

    char *name = entry->d_name;

    char disabled[PATH_MAX];
    module_file_path(disabled, PATH_MAX, name, "disable");

    if (access(disabled, F_OK) == 0) continue;

    char so_path[PATH_MAX];
    module_lib_path(so_path, PATH_MAX, name);

    int lib_fd = open(so_path, O_RDONLY | O_CLOEXEC);
    if (lib_fd == -1) {
      LOGE("Failed loading module \"%s\"", name);

      continue;
    }

    if (context->len == cap) {
      size_t new_cap = cap == 0 ? 8 : cap * 2;
      struct Module *tmp_modules = realloc(context->modules, new_cap * sizeof(struct Module));
      if (tmp_modules == NULL) {
        LOGE("Failed reallocating memory for modules.");

        close(lib_fd);

        goto load_modules_fail;
      }
      context->modules = tmp_modules;
      cap = new_cap;
    }

    context->modules[context->len].name = strdup(name);
    if (context->modules[context->len].name == NULL) {
      LOGE("Failed to strdup for the module \"%s\": %s", name, strerror(errno));

      close(lib_fd);

      goto load_modules_fail;
    }

    context->modules[context->len].lib_fd = lib_fd;
    context->modules[context->len].companion = -1;
    context->len++;
  }

  closedir(dir);

  return;

  load_modules_fail:
    free_modules(context);
    closedir(dir);
}

void free_modules(struct Context *restrict context) {
  for (size_t i = 0; i < context->len; i++) {
    free(context->modules[i].name);
    if (context->modules[i].companion >= 0) close(context->modules[i].companion);
    if (context->modules[i].lib_fd >= 0) close(context->modules[i].lib_fd);
  }

  free(context->modules);
  context->modules = NULL;
  context->len = 0;
}

/* INFO: Every exchange the daemon takes part in is bound by this, client
           and companion sockets alike: a stuck peer must never stall the
           zygote forks waiting behind it.

           Three, because three is the whole budget the loader side gives any
           request it makes (REZYGISKD_IO_TIMEOUT_SEC in the loader's
           daemon.c): serving a client for longer than that only delays every
           fork queued behind it, for a caller that has already given up. */
#define DAEMON_EXCHANGE_TIMEOUT_SECS 3

/* Forks a process that runs "zygiskd <mode> <fd>" and hands it the child end
   of a socket pair, so the companion keeps the daemon's SELinux domain.
   Returns 0 with the parent end in *out_fd, or -1 on failure. */
static int exec_companion(char *restrict argv[], const char *restrict tag, const char *restrict mode, int *out_fd) {
  int sockets[2];
  /* INFO: CLOEXEC keeps every unrelated daemon descriptor (the listening
            socket, other companions' control sockets, accepted client fds)
            out of the freshly execed companion; the child end is explicitly
            un-CLOEXEC'ed below, which is what lets it survive the exec. */
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == -1) {
    LOGE("Failed creating the companion socket pair.");

    return -1;
  }

  int daemon_fd = sockets[0];
  int companion_fd = sockets[1];

  /* INFO: The handshake below runs inside a request handler: a companion
            wedged in its constructor would otherwise hang the daemon — and
            with it every later zygote fork — indefinitely. */
  struct timeval timeout = { .tv_sec = DAEMON_EXCHANGE_TIMEOUT_SECS, .tv_usec = 0 };
  setsockopt(daemon_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  setsockopt(daemon_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

  pid_t pid = fork();
  if (pid < 0) {
    LOGE("Failed forking the companion: %s", strerror(errno));

    close(companion_fd);
    close(daemon_fd);

    return -1;
  }

  if (pid > 0) {
    close(companion_fd);

    int status = 0;

    /* INFO: A signal delivered while waiting would otherwise be read as a
              failed exit: status is still zeroed and WIFEXITED(0) happens to
              be true, so the daemon would carry on with a socket no companion
              is holding. */
    while (waitpid(pid, &status, 0) == -1) {
      if (errno != EINTR) {
        LOGE("Failed waiting for the companion intermediate process: %s", strerror(errno));

        close(daemon_fd);

        return -1;
      }
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      LOGE("Exited with status %d", status);

      close(daemon_fd);

      return -1;
    }

    *out_fd = daemon_fd;

    return 0;
  }

  close(daemon_fd);

  if (fcntl(companion_fd, F_SETFD, 0) == -1) {
    LOGE("Failed removing FD_CLOEXEC flag: %s", strerror(errno));

    close(companion_fd);

    /* INFO: _exit, not exit: this fork still carries the daemon's stdio
              buffers and atexit handlers, and running them here would flush
              the same output the parent is about to flush again. */
    _exit(1);
  }

  char *last = strrchr(argv[0], '/');

  char nice_name[256];
  snprintf(nice_name, sizeof(nice_name), "%s", last == NULL ? argv[0] : last + 1);

  char process_name[256];
  snprintf(process_name, sizeof(process_name), "%s-%s", nice_name, tag);

  char companion_fd_str[32];
  snprintf(companion_fd_str, sizeof(companion_fd_str), "%d", companion_fd);

  char mode_arg[32];
  snprintf(mode_arg, sizeof(mode_arg), "%s", mode);

  char *eargv[] = { process_name, mode_arg, companion_fd_str, NULL };

  /* INFO: The parent waitpids on this process, so it must not become the
            companion itself: fork once more and let the grandchild exec,
            orphaning the long-lived companion to init. The earlier
            non_blocking_execv hid this double fork behind a dead pipe. */
  pid_t inner_pid = fork();
  if (inner_pid == -1) {
    LOGE("Failed forking the companion child: %s", strerror(errno));

    close(companion_fd);

    _exit(1);
  }

  if (inner_pid == 0) {
    execv(ZYGISKD_BIN, eargv);

    LOGE("Failed executing the companion: %s", strerror(errno));

    close(companion_fd);

    _exit(1);
  }

  _exit(0);
}

/* Spawns the companion of a Zygisk module. The library is already open, its
   descriptor is simply handed over. Returns the control socket, -2 when the
   module has no companion entry at all, or -1 on failure. */
int spawn_companion(char *restrict argv[], char *restrict name, int lib_fd) {
  int daemon_fd = -1;
  if (exec_companion(argv, name, "companion", &daemon_fd) == -1) return -1;

  if (write_string(daemon_fd, name) == -1) {
    LOGE("Failed writing module name.");

    close(daemon_fd);

    return -1;
  }

  if (write_fd(daemon_fd, lib_fd) == -1) {
    LOGE("Failed sending library fd.");

    close(daemon_fd);

    return -1;
  }

  uint8_t response = 0;
  if (read_uint8_t(daemon_fd, &response) <= 0) {
    LOGE("Failed reading companion response.");

    close(daemon_fd);

    return -1;
  }

  if (response == 0) {
    close(daemon_fd);

    return -2;
  }

  if (response != 1) {
    LOGE("Unexpected companion response %u", response);

    close(daemon_fd);

    return -1;
  }

  return daemon_fd;
}

/* INFO: Pushes the root implementation and the module list to the controller
         socket, which the monitor folds into the module description. Sent once
         at startup and again whenever the module list changes. */
void send_daemon_info(const struct Context *restrict context) {
  struct root_impl impl;
  get_impl(&impl);

  char impl_name[LONGEST_ROOT_IMPL_NAME];
  stringify_root_impl_name(impl, impl_name);

  /* INFO: The count has to match what is actually sent below: tombstoned
            slots carry no name and are not announced, so the live module
            entries are counted first. */
  uint32_t modules_len = 0;
  for (size_t i = 0; i < context->len; i++) {
    if (context->modules[i].name != NULL) modules_len++;
  }

  /* INFO: The announcement is one datagram: header, root implementation,
            module count. The entries follow as one datagram each, so the
            reader never holds a record open across a wakeup. */
  struct controller_dgram dgram = { .len = 0 };

  if (!controller_dgram_put_u8(&dgram, DAEMON_SET_INFO) ||
      !controller_dgram_put_string(&dgram, impl_name) ||
      !controller_dgram_put_u32(&dgram, modules_len)) {
    LOGE("The daemon info announcement does not fit one datagram");

    return;
  }

  controller_dgram_send(&dgram);

  for (size_t i = 0; i < context->len; i++) {
    /* INFO: Tombstoned slots carry no name and are not announced. */
    if (context->modules[i].name == NULL) continue;

    send_module_info(context->modules[i].name);
  }
}

/* INFO: The ceiling of the reload snapshot: more modules than this are
           beyond any install this serves, and the reload keeps what it has
           rather than growing the stack further. */
#define RELOAD_SNAPSHOT_MAX 512

/* Re-reads the modules directory without moving a live index.

   A zygote that already read the list holds indices into context->modules, which
   is what the RemoveModule tombstone exists for; a rebuild-from-scratch threw
   that away. So the reload merges: gone modules are tombstoned where they sit,
   kept ones are refreshed (their library descriptor re-opened), new ones
   appended. */
void reload_modules(struct Context *restrict context) {
  /* INFO: The directory is read into a snapshot first, so that "is this
            module still on disk" is answered against one instant of it. */
  char *names[RELOAD_SNAPSHOT_MAX];
  int lib_fds[RELOAD_SNAPSHOT_MAX];
  size_t snapshot_len = 0;

  DIR *dir = opendir(ZYGISK_MODULES_DIR);
  if (dir != NULL) {
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL && snapshot_len < RELOAD_SNAPSHOT_MAX) {
      if (entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN) continue;
      if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0 || strcmp(entry->d_name, ZYGISK_MODULE_ID) == 0) continue;

      char disabled[PATH_MAX];
      module_file_path(disabled, PATH_MAX, entry->d_name, "disable");
      if (access(disabled, F_OK) == 0) continue;

      char so_path[PATH_MAX];
      module_lib_path(so_path, PATH_MAX, entry->d_name);

      int lib_fd = open(so_path, O_RDONLY | O_CLOEXEC);
      if (lib_fd == -1) continue;

      names[snapshot_len] = strdup(entry->d_name);
      if (names[snapshot_len] == NULL) {
        close(lib_fd);

        continue;
      }

      lib_fds[snapshot_len] = lib_fd;
      snapshot_len++;
    }

    closedir(dir);
  }

  /* INFO: Existing slots: kept and refreshed when the module stayed,
            tombstoned where RemoveModule would put it when it did not. */
  for (size_t i = 0; i < context->len; i++) {
    struct Module *module = &context->modules[i];
    if (module->name == NULL) continue;

    size_t at = snapshot_len;
    for (size_t s = 0; s < snapshot_len; s++) {
      if (names[s] != NULL && strcmp(names[s], module->name) == 0) {
        at = s;

        break;
      }
    }

    if (at == snapshot_len) {
      if (module->companion >= 0) {
        close(module->companion);
        module->companion = -1;
      }

      if (module->lib_fd >= 0) {
        close(module->lib_fd);
        module->lib_fd = -1;
      }

      free(module->name);
      module->name = NULL;

      continue;
    }

    /* INFO: The library descriptor is re-opened even for a module that did
              not change: a rename update swaps the file under the old name,
              and the descriptor is the only thing that names what is served. */
    if (module->lib_fd >= 0) close(module->lib_fd);
    module->lib_fd = lib_fds[at];

    free(names[at]);
    names[at] = NULL;
  }

  /* Append all newly discovered modules in a single reallocation so existing indices stay stable. */
  size_t new_count = 0;
  for (size_t s = 0; s < snapshot_len; s++) {
    if (names[s] != NULL) new_count++;
  }

  if (new_count > 0) {
    struct Module *grown = NULL;
    if (new_count <= SIZE_MAX / sizeof(struct Module) - context->len) {
      grown = realloc(context->modules, (context->len + new_count) * sizeof(struct Module));
    }
    if (grown == NULL) {
      LOGE("Failed growing the module table by %zu entries", new_count);
      for (size_t s = 0; s < snapshot_len; s++) {
        if (names[s] == NULL) continue;
        close(lib_fds[s]);
        free(names[s]);
      }
    } else {
      context->modules = grown;
      for (size_t s = 0; s < snapshot_len; s++) {
        if (names[s] == NULL) continue;
        context->modules[context->len].name = names[s];
        context->modules[context->len].lib_fd = lib_fds[s];
        context->modules[context->len].companion = -1;
        context->len++;
      }
    }
  }

  send_daemon_info(context);
}
