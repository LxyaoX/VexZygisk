#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <linux/limits.h>
#include <unistd.h>

#include "constants.h"
#include "zygisk_paths.h"
#include "root_impl/common.h"
#include "utils.h"
#include "zygiskd_internal.h"

#ifdef ROOT_IMPL_APATCH
  #define PROCESS_ROOT_IS_ACTIVE PROCESS_ROOT_IS_APATCH
#else
  #define PROCESS_ROOT_IS_ACTIVE PROCESS_ROOT_IS_KSU
#endif

static int create_daemon_socket(void) {
  set_socket_create_context("u:r:zygote:s0");

  return unix_listener_from_path(ZYGISK_CP_SOCKET);
}

/* INFO: Per-connection state handed to every action handler. One struct keeps
         the handler signature stable and lets dispatch stay a plain table. */
struct Client {
  int fd;
  struct Context *context;
  char *restrict *argv;
  bool *first_process;
};

typedef void (*action_handler_t)(struct Client *client);

struct ActionHandler {
  enum DaemonSocketAction action;
  const char *name;
  action_handler_t handler;
};

static void handle_zygote_injected(struct Client *client) {
  (void) client;

  unix_datagram_sendto(ZYGISK_CONTROLLER_SOCKET, &(uint8_t){ ZYGOTE_INJECTED }, sizeof(uint8_t));
}

/* INFO: A restarted zygote drops every companion, the loader asks for them
         again as it needs them. The module list is re-read here as well, so a
         module installed while the daemon was running is picked up without a
         reboot, and one that disappeared is dropped. */
static void handle_zygote_restart(struct Client *client) {
  (void) client->fd;

  for (size_t i = 0; i < client->context->len; i++) {
    if (client->context->modules[i].companion >= 0) {
      close(client->context->modules[i].companion);
    }
    client->context->modules[i].companion = -1;
  }

  /* INFO: The new zygote has not forked anything yet, so the first process
            it specializes should count as "first" again: that is what arms
            the clean mount namespace probe on the loader side. */
  *client->first_process = true;

  reload_modules(client->context);
}

static void handle_get_process_flags(struct Client *client) {
  uint32_t uid = 0;
  ssize_t ret = read_uint32_t(client->fd, &uid);
  ASSURE_SIZE_READ("GetProcessFlags", "uid", ret, sizeof(uid), return);

  /* INFO: Sent by the loader, unused here since only UIDs are queried. */
  char process[PROCESS_NAME_MAX_LEN];
  ret = read_string(client->fd, process, sizeof(process));
  if (ret == -1) {
    LOGE("Failed reading process name.");

    return;
  }

  uint32_t flags = 0;
  if (*client->first_process) {
    flags |= PROCESS_IS_FIRST_STARTED;

    *client->first_process = false;
  }

  /* INFO: "Unknown" must not fall into the else branch below: that branch asks
            about should_umount, and a manager answering yes to it gets the module
            tree reverted out of its own namespace, which blanks every WebUI. So
            an unclassified process is neither manager nor denylisted. */
  enum uid_manager_state manager = uid_is_manager(uid);

  if (manager == UID_MANAGER_YES) {
    flags |= PROCESS_IS_MANAGER;
  } else if (manager == UID_MANAGER_NO) {
    /* INFO: One backend query per request: on the APatch flavour the two
              flags used to cost a config stat each, twice per fork. */
    bool granted_root = false;
    bool should_umount = false;

    uid_query_root(uid, &granted_root, &should_umount);

    if (granted_root) {
      flags |= PROCESS_GRANTED_ROOT;
    }
    if (should_umount) {
      flags |= PROCESS_ON_DENYLIST;
    }
  } else {
    LOGW("Could not tell whether uid %u is the manager; leaving it unclassified.", uid);
  }

  flags |= PROCESS_ROOT_IS_ACTIVE;

  ret = write_uint32_t(client->fd, flags);
  ASSURE_SIZE_WRITE("GetProcessFlags", "flags", ret, sizeof(flags), return);
}

static void handle_get_info(struct Client *client) {
  uint32_t flags = 0;

  flags |= PROCESS_ROOT_IS_ACTIVE;

  ssize_t ret = write_uint32_t(client->fd, flags);
  ASSURE_SIZE_WRITE("GetInfo", "flags", ret, sizeof(flags), return);

  pid_t pid = getpid();
  ret = write_uint32_t(client->fd, (uint32_t)pid);
  ASSURE_SIZE_WRITE("GetInfo", "pid", ret, sizeof(uint32_t), return);

  /* INFO: Tombstoned slots carry no name and are not listed; this answer has
            no index contract, unlike ReadModules, so the list is compacted. */
  size_t modules_count = 0;
  for (size_t i = 0; i < client->context->len; i++) {
    if (client->context->modules[i].name != NULL) modules_count++;
  }

  ret = write_size_t(client->fd, modules_count);
  ASSURE_SIZE_WRITE("GetInfo", "modules_count", ret, sizeof(uint32_t), return);

  for (size_t i = 0; i < client->context->len; i++) {
    if (client->context->modules[i].name == NULL) continue;

    ret = write_string(client->fd, client->context->modules[i].name);
    if (ret == -1) {
      LOGE("Failed writing module name.");

      return;
    }
  }
}

static void handle_read_modules(struct Client *client) {
  /* INFO: The full slot range is sent, empty strings standing in for
            tombstoned slots, so the indexes a zygote derives from this list
            stay those of the daemon's array - which is what
            RequestCompanionSocket and GetModuleDir are addressed with. */
  size_t clen = client->context->len;
  ssize_t ret = write_size_t(client->fd, clen);
  ASSURE_SIZE_WRITE("ReadModules", "len", ret, sizeof(uint32_t), return);

  for (size_t i = 0; i < clen; i++) {
    if (client->context->modules[i].name == NULL) {
      if (write_string(client->fd, "") == -1) {
        LOGE("Failed writing tombstoned module path.");

        return;
      }

      continue;
    }

    char lib_path[PATH_MAX];
    module_lib_path(lib_path, PATH_MAX, client->context->modules[i].name);

    if (write_string(client->fd, lib_path) == -1) {
      LOGE("Failed writing module path.");

      return;
    }
  }
}

static void handle_request_companion_socket(struct Client *client) {
  size_t index = 0;
  ssize_t ret = read_size_t(client->fd, &index);
  ASSURE_SIZE_READ("RequestCompanionSocket", "index", ret, sizeof(uint32_t), return);

  if (index >= client->context->len || client->context->modules[index].name == NULL) {
    LOGE("Invalid module index: %zu", index);

    ret = write_uint8_t(client->fd, 0);
    ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), return);

    return;
  }

  struct Module *module = &client->context->modules[index];
  if (module->companion >= 0) {
    if (!check_unix_socket(module->companion, false)) {
      LOGE(" - Companion for module \"%s\" crashed", module->name);

      close(module->companion);
      module->companion = -1;
    }
  }

  /* INFO: Only -1 means "no companion has been attempted yet"; -2 is the
             cached answer of a spawn that found no entry in the library, and
             re-running that spawn on every request would fork a process pair
             each time a companion-less module asks for one. */
  if (module->companion == -1) {
    module->companion = spawn_companion(client->argv, module->name, module->lib_fd);

    if (module->companion >= 0) {
      LOGI(" - Spawned companion for \"%s\": %d", module->name, module->companion);
    } else if (module->companion == -2) {
      LOGE(" - No companion spawned for \"%s\" because it has no entry.", module->name);
    } else {
      LOGE(" - Failed to spawn companion for \"%s\": %s", module->name, strerror(errno));
    }
  }

  /* The companion socket is ready to receive the client fd. */
  if (module->companion >= 0) {
    LOGD(" - Sending companion fd socket of module \"%s\"", module->name);

    if (write_fd(module->companion, client->fd) == -1) {
      LOGE(" - Failed to send companion fd socket of module \"%s\"", module->name);

      ret = write_uint8_t(client->fd, 0);
      ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), return);

      close(module->companion);
      module->companion = -1;
    }
  } else {
    /* INFO: The failure itself was already logged when the spawn was
               attempted; only the rejection is left to send here. */
    ret = write_uint8_t(client->fd, 0);
    ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), return);
  }
}

static void handle_get_module_dir(struct Client *client) {
  size_t index = 0;
  ssize_t ret = read_size_t(client->fd, &index);
  ASSURE_SIZE_READ("GetModuleDir", "index", ret, sizeof(uint32_t), return);

  if (index >= client->context->len || client->context->modules[index].name == NULL) {
    LOGE("Invalid module index: %zu", index);

    ret = write_uint8_t(client->fd, 0);
    ASSURE_SIZE_WRITE("GetModuleDir", "response", ret, sizeof(uint8_t), return);

    return;
  }

  char module_dir[PATH_MAX];
  module_dir_path(module_dir, PATH_MAX, client->context->modules[index].name);

  int fd = open(module_dir, O_RDONLY | O_CLOEXEC);
  if (fd == -1) {
    PLOGE("Failed opening module directory");

    goto send_failure;
  }

  if (write_fd(client->fd, fd) == -1) {
    PLOGE("Failed sending module directory fd");

    close(fd);

    goto send_failure;
  }

  close(fd);

  return;

  send_failure:
    ret = write_uint8_t(client->fd, 0);
    ASSURE_SIZE_WRITE("GetModuleDir", "response", ret, sizeof(uint8_t), return);
}

static void handle_update_mount_namespace(struct Client *client) {
  uint32_t target_process = 0;
  ssize_t ret = read_uint32_t(client->fd, &target_process);
  ASSURE_SIZE_READ("UpdateMountNamespace", "pid", ret, sizeof(target_process), return);

  uint8_t mns_state = 0;
  ret = read_uint8_t(client->fd, &mns_state);
  ASSURE_SIZE_READ("UpdateMountNamespace", "mns_state", ret, sizeof(mns_state), return);

  uint32_t our_pid = (uint32_t)getpid();
  ret = write_uint32_t(client->fd, our_pid);
  ASSURE_SIZE_WRITE("UpdateMountNamespace", "our_pid", ret, sizeof(our_pid), return);

  /* INFO: Clean is the only state this protocol carries; anything else is a
            loader this daemon does not match. */
  if (mns_state > (uint8_t)Clean) {
    LOGE("Invalid mount namespace state: %u", (unsigned int)mns_state);

    ret = write_uint32_t(client->fd, (uint32_t)0);
    ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(uint32_t), return);

    return;
  }

  int ns_fd = save_mns_fd((pid_t)target_process);
  if (ns_fd == -1) {
    LOGE("Failed to save mount namespace fd for pid %u: %s", target_process, strerror(errno));

    ret = write_uint32_t(client->fd, (uint32_t)0);
    ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(ns_fd), return);

    return;
  }

  ret = write_uint32_t(client->fd, (uint32_t)ns_fd);
  ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(ns_fd), return);
}

static void handle_remove_module(struct Client *client) {
  size_t index = 0;
  ssize_t ret = read_size_t(client->fd, &index);
  ASSURE_SIZE_READ("RemoveModule", "index", ret, sizeof(uint32_t), return);

  if (index >= client->context->len) {
    LOGE("Invalid module index: %zu", index);

    ret = write_uint8_t(client->fd, 0);
    ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(uint8_t), return);

    return;
  }

  /* INFO: The slot is tombstoned instead of removed: zygotes that already read
            the module list hold indices into it, and compacting the array
            shifts every module after the slot to the left, so a companion or
            module-dir request from a still-running zygote would land on the
            wrong module. A tombstone keeps the positions stable; ReadModules
            hands out an empty path for it and new zygotes skip the slot. */
  struct Module *module = &client->context->modules[index];
  if (module->companion >= 0) {
    close(module->companion);
    module->companion = -1;
  }

  free(module->name);
  module->name = NULL;

  if (module->lib_fd >= 0) {
    close(module->lib_fd);
    module->lib_fd = -1;
  }

  ret = write_uint8_t(client->fd, 1);
  ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(uint8_t), return);
}

/* INFO: Ordered by action value; the table is small enough that a linear scan
         costs less than the socket round trip around it. */
static const struct ActionHandler kActionHandlers[] = {
  { ZygoteInjected,         "ZygoteInjected",         handle_zygote_injected         },
  { GetProcessFlags,        "GetProcessFlags",        handle_get_process_flags       },
  { GetInfo,                "GetInfo",                handle_get_info                },
  { ReadModules,            "ReadModules",            handle_read_modules            },
  { RequestCompanionSocket, "RequestCompanionSocket", handle_request_companion_socket },
  { GetModuleDir,           "GetModuleDir",           handle_get_module_dir          },
  { ZygoteRestart,          "ZygoteRestart",          handle_zygote_restart          },
  { UpdateMountNamespace,   "UpdateMountNamespace",   handle_update_mount_namespace  },
  { RemoveModule,           "RemoveModule",           handle_remove_module           }
};

static const struct ActionHandler *find_action_handler(enum DaemonSocketAction action) {
  for (size_t i = 0; i < sizeof(kActionHandlers) / sizeof(kActionHandlers[0]); i++) {
    if (kActionHandlers[i].action == action) return &kActionHandlers[i];
  }

  return NULL;
}

static void serve_accepted(int client_fd, struct Context *restrict context, char *restrict argv[], bool *first_process) {
  /* INFO: Bound a single exchange so a stuck client cannot stall the zygote
            forks waiting behind it. A control session clears this for itself:
            it is read while it is quiet, which is most of its life. */
  struct timeval timeout = { .tv_sec = DAEMON_EXCHANGE_TIMEOUT_SECS, .tv_usec = 0 };
  setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

  uint8_t action8 = 0;
  ssize_t len = read_uint8_t(client_fd, &action8);
  if (len == -1) {
    PLOGE("read action");

    close(client_fd);

    return;
  } else if (len == 0) {
    /* INFO: A client that connects and leaves used to end the loop and take
              the daemon down; only a failed accept should do that. */
    LOGI("Client disconnected before sending an action");

    close(client_fd);

    return;
  }

  const struct ActionHandler *handler = find_action_handler((enum DaemonSocketAction)action8);
  if (handler == NULL) {
    LOGE("Unknown daemon action: %u", (unsigned int)action8);

    close(client_fd);

    return;
  }

  struct Client client = {
    .fd            = client_fd,
    .context       = context,
    .argv          = argv,
    .first_process = first_process
  };

  handler->handler(&client);

  close(client_fd);
}

static void serve_loop(int socket_fd, struct Context *restrict context, char *restrict argv[]) {
  bool first_process = true;

  struct pollfd polled = { .fd = socket_fd, .events = POLLIN, .revents = 0 };

  while (1) {
    polled.revents = 0;

    const int ready = poll(&polled, 1, -1);
    if (ready == -1) {
      /* A signal (EINTR) only interrupts this one wait; keep serving. */
      if (errno == EINTR) continue;

      PLOGE("poll");

      return;
    }

    if ((polled.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
      LOGE("Listening socket poll error: 0x%x", (unsigned int)polled.revents);

      return;
    }

    if ((polled.revents & POLLIN) == 0) continue;

    /* INFO: CLOEXEC on the accepted fd keeps client connections out of the
              companion processes forked while a handler runs. */
    int client_fd = accept4(socket_fd, NULL, NULL, SOCK_CLOEXEC);
    if (client_fd == -1) {
      /* A signal (EINTR) only interrupts this one wait; keep serving. */
      if (errno == EINTR) continue;

      /* INFO: These describe this one connection, or a shortage that clears,
                not a dead listener. Returning here used to end serve_loop and
                take the daemon down with it - every cached companion included -
                until the monitor noticed and started another one. */
      if (errno == ECONNABORTED || errno == EMFILE || errno == ENFILE ||
          errno == ENOBUFS || errno == ENOMEM) {
        PLOGE("accept");

        /* INFO: A shortage needs a moment to clear; without a pause this
                  would spin on it. */
        usleep(100000);

        continue;
      }

      PLOGE("accept");

      return;
    }

    serve_accepted(client_fd, context, argv, &first_process);
  }
}

void zygiskd_start(char *restrict argv[]) {
  /* load_modules and the socket handlers free through free_modules, so the
     context must start as a clean zeroed slate on every path. */
  struct Context context = { 0 };

  struct root_impl impl;
  get_impl(&impl);

  load_modules(&context);
  send_daemon_info(&context);

  LOGI("Sent root implementation and modules information to controller socket");

  int socket_fd = create_daemon_socket();
  if (socket_fd == -1) {
    LOGE("Failed creating daemon socket");

    free_modules(&context);

    root_impl_cleanup();

    return;
  }

  struct sigaction sa = { .sa_handler = SIG_IGN };
  sigaction(SIGPIPE, &sa, NULL);

  serve_loop(socket_fd, &context, argv);

  close(socket_fd);
  free_modules(&context);
  root_impl_cleanup();
}
