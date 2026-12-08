#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "daemon.h"
#include "socket_utils.h"
#include "utils.h"

#include "monitor_internal.h"

#define CMD_ZYGOTE_INJECTED ZYGOTE64_INJECTED
#define CMD_DAEMON_SET_INFO DAEMON64_SET_INFO
#define CMD_DAEMON_SET_ERROR_INFO DAEMON64_SET_ERROR_INFO

void free_environment_information(void) {
  if (environment_information.modules != NULL) {
    for (uint32_t i = 0; i < environment_information.modules_len; i++) {
      free(environment_information.modules[i].name);
    }
  }

  free(environment_information.modules);
  environment_information.modules = NULL;
}

int monitor_sock_fd = -1;

/* INFO: The monitor's own socket address, which the listener and a one-shot
         control sender both have to build. Only the path not fitting can fail,
         and each caller turns that into its own error, so the length it returns
         is all that has to travel back: the socklen to hand bind(2)/sendto(2),
         or -1. */
static int controller_addr(struct sockaddr_un *addr) {
  memset(addr, 0, sizeof(*addr));

  addr->sun_family = AF_UNIX;

  int path_len = snprintf(addr->sun_path, sizeof(addr->sun_path), "%s", ZYGISK_CONTROLLER_SOCKET);
  if (path_len < 0 || (size_t)path_len >= sizeof(addr->sun_path)) return -1;

  return (int)(sizeof(sa_family_t) + (size_t)path_len);
}

bool rezygiskd_listener_init(void) {
  monitor_sock_fd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (monitor_sock_fd == -1) {
    PLOGE("socket create");

    return false;
  }

  struct sockaddr_un addr = { 0 };

  int socklen = controller_addr(&addr);
  if (socklen == -1) {
    LOGE("The monitor socket path does not fit into sockaddr_un");

    close(monitor_sock_fd);
    monitor_sock_fd = -1;

    return false;
  }

  unlink(ZYGISK_CONTROLLER_SOCKET);

  if (bind(monitor_sock_fd, (struct sockaddr *)&addr, (socklen_t)socklen) == -1) {
    PLOGE("bind socket");

    /* INFO: Closed here as on the path above that also gives up, so the fd does
              not outlive the function that decided it is useless. */
    close(monitor_sock_fd);
    monitor_sock_fd = -1;

    return false;
  }

  return true;
}

/* INFO: Upper bound for one length-prefixed string the daemon sends. Every one
         of them is a name or a message — a module id, a target, the root
         solution, an error text — so this ceiling is generous by orders of
         magnitude while still keeping a corrupted length from being trusted. */
#define MONITOR_STRING_MAX (64u * 1024u)

/* One controller datagram with a parse cursor; oversized buffer lets MSG_TRUNC reject overlong frames. */
#define MONITOR_DGRAM_MAX (8u * 1024u)

struct monitor_dgram {
  uint8_t bytes[MONITOR_DGRAM_MAX];
  ssize_t len;
  size_t pos;
};

/* INFO: Reads one whole datagram, or answers -1 for "nothing to read right
         now" (EAGAIN) and other errors, which the caller distinguishes by
         errno only for the log line. MSG_TRUNC makes the return value the
         datagram's real length, so a datagram too big for the buffer is
         detectable instead of silently cut. */
static ssize_t monitor_recv_dgram(struct monitor_dgram *dgram) {
  dgram->pos = 0;

  ssize_t got = recv(monitor_sock_fd, dgram->bytes, sizeof(dgram->bytes), MSG_DONTWAIT | MSG_TRUNC);
  if (got > (ssize_t)sizeof(dgram->bytes)) return -1;

  return got;
}

static bool dgram_take_u8(struct monitor_dgram *dgram, uint8_t *out) {
  if (dgram->pos + sizeof(*out) > (size_t)dgram->len) return false;

  *out = dgram->bytes[dgram->pos];
  dgram->pos += sizeof(*out);

  return true;
}

static bool dgram_take_u32(struct monitor_dgram *dgram, uint32_t *out) {
  if (dgram->pos + sizeof(*out) > (size_t)dgram->len) return false;

  memcpy(out, &dgram->bytes[dgram->pos], sizeof(*out));
  dgram->pos += sizeof(*out);

  return true;
}

/* INFO: One length-prefixed string out of the datagram, freshly allocated,
         or NULL when the datagram is too short for the length it announces -
         the refusal that keeps a truncated datagram from being walked past
         its end. */
static char *dgram_take_string(struct monitor_dgram *dgram, const char *what) {
  uint32_t length = 0;
  if (!dgram_take_u32(dgram, &length)) {
    LOGE("VexZygiskd%s %s len is not in the datagram", MONITOR_ABI, what);

    return NULL;
  }

  if (length > MONITOR_STRING_MAX || dgram->pos + length > (size_t)dgram->len) {
    LOGE("VexZygiskd%s %s length %u is out of range for the datagram", MONITOR_ABI, what, length);

    return NULL;
  }

  char *value = malloc((size_t)length + 1);
  if (value == NULL) {
    PLOGE("malloc VexZygiskd%s %s", MONITOR_ABI, what);

    return NULL;
  }

  memcpy(value, &dgram->bytes[dgram->pos], length);
  dgram->pos += length;
  value[length] = '\0';

  return value;
}

/* INFO: One command from the daemon, dispatched with the datagram it arrived
         in. Declared here because the module list reader hands a command
         datagram that arrives between two module entries to it rather than
         treating the interleave as a broken list. */
static void dispatch_daemon_command(uint8_t cmd, struct monitor_dgram *dgram);

/* Parse module list from daemon datagrams; any error unwinds cleanly to empty lists. */
#define MONITOR_MODULES_MAX 4096u

static void read_daemon_modules(uint32_t modules_len) {
  free_environment_information();
  environment_information.modules_len = 0;

  if (modules_len == 0) {
    update_status(NULL);

    return;
  }

  if (modules_len > MONITOR_MODULES_MAX) {
    LOGE("VexZygiskd%s module count %u exceeds bound", MONITOR_ABI, modules_len);
    free(environment_information.root_impl);
    environment_information.root_impl = NULL;
    update_status(NULL);

    return;
  }

  environment_information.modules_len = modules_len;
  environment_information.modules = calloc(modules_len, sizeof(struct daemon_module));

  if (environment_information.modules == NULL) {
    PLOGE("malloc VexZygiskd%s module list", MONITOR_ABI);

    /* INFO: The length is reset with the allocation it describes: a non-zero
              length next to a NULL array is one refactor away from an
              over-read, and every consumer pairs the two. */
    environment_information.modules_len = 0;

    free(environment_information.root_impl);
    environment_information.root_impl = NULL;

    free_environment_information();

    return;
  }

  /* INFO: The index only moves when an entry was read: a control command
            that arrives between two entries (this socket also carries the
            user's ctl commands) is dispatched on the spot and the expected
            entry still follows. */
  for (size_t i = 0; i < environment_information.modules_len; ) {
    struct daemon_module *module = &environment_information.modules[i];

    /* INFO: One datagram per entry. The wait is bounded because the entries
              follow the announcement synchronously: an empty socket here
              means a datagram was lost, and waiting forever would stall the
              monitor on a list that is never coming. */
    struct monitor_dgram dgram;
    ssize_t got = monitor_recv_dgram(&dgram);

    if (got == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      struct pollfd waiting = { .fd = monitor_sock_fd, .events = POLLIN };

      int ready;
      do {
        ready = poll(&waiting, 1, 500);
      } while (ready == -1 && errno == EINTR);

      if (ready > 0) got = monitor_recv_dgram(&dgram);
    }

    if (got <= 0) {
      LOGE("VexZygiskd%s module %zu never arrived", MONITOR_ABI, i);

      goto set_info_modules_cleanup;
    }

    dgram.len = got;

    uint8_t entry_cmd = 0;
    if (!dgram_take_u8(&dgram, &entry_cmd)) {
      LOGE("An empty datagram where module entry %zu was announced", i);

      goto set_info_modules_cleanup;
    }

    /* INFO: The daemon's own commands are the interleave that can legitimately
              arrive here - a user ctl raced the list. A module entry outside
              a list is handled one level up; anything else is a protocol
              break and the list is refused rather than guessed at. */
    if (entry_cmd == (uint8_t)START || entry_cmd == (uint8_t)STOP || entry_cmd == (uint8_t)EXIT ||
        entry_cmd == (uint8_t)CMD_ZYGOTE_INJECTED || entry_cmd == (uint8_t)CMD_DAEMON_SET_ERROR_INFO) {
      dispatch_daemon_command(entry_cmd, &dgram);

      continue;
    }

    if (entry_cmd != (uint8_t)DAEMON64_MODULE_ENTRY) {
      LOGE("Expected a module entry datagram, found command %u instead", (unsigned)entry_cmd);

      goto set_info_modules_cleanup;
    }

    module->name = dgram_take_string(&dgram, "module name");
    if (module->name == NULL) goto set_info_modules_cleanup;

    LOGD("VexZygiskd%s module %zu: %s", MONITOR_ABI, i, module->name);

    i++;
  }

  update_status(NULL);

  return;

  /* INFO: Reached from any failed read above. The array was calloc'ed, so
            free_environment_information walks the full list. */
  set_info_modules_cleanup:
    free(environment_information.root_impl);
    environment_information.root_impl = NULL;

    free_environment_information();
    environment_information.modules_len = 0;

    update_status(NULL);

    return;
}


static void dispatch_daemon_command(uint8_t cmd, struct monitor_dgram *dgram) {
  switch (cmd) {
    case START: {
      if (tracing_state == STOPPING) {
        LOGI("Continue tracing init");

        tracing_state = TRACING;
        monitor_stop_reason = NULL;
      } else if (tracing_state == STOPPED) {
        LOGI("Start tracing init");

        /* INFO: Checked here the way claim_init_tracer() checks it. A seize
                  that failed would leave this monitor believing it was tracing
                  init, and every later decision - the fork handling, the
                  status line the manager reads - made on that belief. Staying
                  where it is the honest answer, and the status reports it. */
        if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
          PLOGE("seize init");
        } else {
          tracing_state = TRACING;
          monitor_stop_reason = NULL;
        }
      }

      update_status(NULL);

      break;
    }
    case STOP: {
      if (tracing_state == TRACING) {
        LOGI("Stop tracing requested");

        tracing_state = STOPPING;
        monitor_stop_reason = "stopped with `ctl stop`";

        ptrace(PTRACE_INTERRUPT, 1, 0, 0);
        update_status(NULL);
      }

      break;
    }
    case EXIT: {
      LOGI("Prepare for exit ...");

      tracing_state = EXITING;

      /* Sent by the module installer before rewriting module.prop to avoid racing status updates. */
      monitor_stop_reason = "an update was installed - reboot to start it";

      update_status(NULL);
      monitor_events_stop();

      break;
    }
    case CMD_ZYGOTE_INJECTED: {
      LOGI("Received Zygote%s injected command", MONITOR_ABI);

      status.zygote_injected = true;

      /* Successful injection clears the crash-loop counter (including routine WebView zygote restarts). */
      count_zygote = 0;

      update_status(NULL);

      break;
    }
    case CMD_DAEMON_SET_INFO: {
      LOGD("Received VexZygiskd%s info", MONITOR_ABI);

      /* INFO: Read into a local first: a failed read then leaves the previous
                value in place instead of dropping it. */
      char *root_impl = dgram_take_string(dgram, "root impl");
      if (root_impl == NULL) break;

      uint32_t modules_len = 0;
      if (!dgram_take_u32(dgram, &modules_len)) {
        LOGE("VexZygiskd%s modules len is not in the datagram", MONITOR_ABI);

        free(root_impl);

        break;
      }

      free(environment_information.root_impl);
      environment_information.root_impl = root_impl;

      LOGD("VexZygiskd%s root impl: %s", MONITOR_ABI, environment_information.root_impl);

      read_daemon_modules(modules_len);

      break;
    }
    case CMD_DAEMON_SET_ERROR_INFO: {
      LOGD("Received VexZygiskd%s error info", MONITOR_ABI);

      /* INFO: Same ordering as the info case above: the old text survives a
                failed read. */
      char *error_info = dgram_take_string(dgram, "error info");
      if (error_info == NULL) break;

      free(status.daemon_error_info);
      status.daemon_error_info = error_info;

      LOGD("VexZygiskd%s error info: %s", MONITOR_ABI, status.daemon_error_info);

      update_status(NULL);

      break;
    }
  }
}

void rezygiskd_listener_callback(void) {
  while (1) {
    struct monitor_dgram dgram;
    ssize_t got = monitor_recv_dgram(&dgram);
    if (got == -1) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;

      /* INFO: Any other error is permanent for this socket - continuing
                would spin the monitor at 100% CPU on the same failure. The
                next datagram the daemon sends re-arms the edge event. */
      PLOGE("read socket");

      break;
    }

    /* INFO: A zero-length datagram carries no command; skip it and keep
              draining instead of dispatching on stale state. */
    if (got == 0) continue;

    dgram.len = got;

    uint8_t cmd = 0;
    if (!dgram_take_u8(&dgram, &cmd)) continue;

    /* INFO: A module entry outside the list it belongs to is a stray record,
              not a command: nothing is mid-list here, so it is dropped
              rather than dispatched. */
    if (cmd == (uint8_t)DAEMON64_MODULE_ENTRY) {
      LOGW("A module entry datagram arrived outside a module list, dropping it");

      continue;
    }

    dispatch_daemon_command(cmd, &dgram);
  }
}

void rezygiskd_listener_stop(void) {
  if (monitor_sock_fd >= 0) {
    close(monitor_sock_fd);
    monitor_sock_fd = -1;
    unlink(ZYGISK_CONTROLLER_SOCKET);
  }
}

/* INFO: How long a freshly forked daemon is given to bind its socket before the
         socket's absence is read as "unreachable". Only exists so the daemon
         that was just forked cannot be mistaken for a stale one and killed
         before it had time to bind. */
#define DAEMON_SETTLE_SECONDS 5

/* INFO: When the current daemon was forked, on the monotonic clock. */
static struct timespec daemon_forked_at = {};

/* Treat a daemon as unreachable only on ENOENT/ENOTDIR (e.g. socket cleared by soft reboot). */
static bool daemon_socket_present(void) {
  if (access(ZYGISK_CP_SOCKET, F_OK) == 0) return true;

  return errno != ENOENT;
}

bool ensure_daemon_created(void) {
  pid_t stale_pid = -1;

  if (status.daemon_pid != -1) {
    struct timespec now = {};
    clock_gettime(CLOCK_MONOTONIC, &now);

    if (now.tv_sec - daemon_forked_at.tv_sec < DAEMON_SETTLE_SECONDS || daemon_socket_present()) {
      LOGD("VexZygiskd%s already running", MONITOR_ABI);

      return status.daemon_running;
    }

    LOGW("VexZygiskd%s is alive but %s is gone, replacing it", MONITOR_ABI, ZYGISK_CP_SOCKET);

    /* INFO: Recorded rather than killed on the spot. Killing here and forking
              afterwards would let a failed fork leave nothing behind at all,
              turning a transient failure - ENOMEM on a loaded device - into the
              permanent "not running" answer below. The old daemon keeps its
              socket until the replacement has taken the path over. */
    stale_pid = status.daemon_pid;

    status.daemon_pid = -1;
    status.daemon_running = false;
  }

  pid_t pid = fork();
  if (pid < 0) {
    PLOGE("create VexZygiskd%s", MONITOR_ABI);

    /* INFO: Put the daemon that was about to be replaced back as the current
              one. It cannot be connected to, but neither can nothing, and the
              next attempt is still free to replace it. */
    if (stale_pid != -1) {
      status.daemon_pid = stale_pid;
      status.daemon_running = true;
    }

    return false;
  }

  if (pid == 0) {
    char daemon_name[] = "./bin/zygiskd" MONITOR_ABI;

    execl(daemon_name, daemon_name, NULL);

    PLOGE("exec VexZygiskd%s failed", MONITOR_ABI);

    /* INFO: _exit, not exit: this child still carries the monitor's stdio
              buffers, and flushing them here would duplicate the output the
              parent is about to produce; the atexit handlers of the monitor
              image do not belong in a process that never became the daemon. */
    _exit(1);
  }

  if (stale_pid != -1) {
    /* INFO: The stale daemon is killed rather than abandoned: it holds a socket
              nobody can reach any more, and leaving it behind would leak one
              daemon per replacement. Its own exit is then reaped by the generic
              child handling, which no longer matches it against the pid below,
              and answers it as what it is - a process that already exited. */
    kill(stale_pid, SIGKILL);
  }

  /* INFO: A daemon that has just come up answers whatever the last one said on
            its way out. The text is deliberately not cleared where it is set -
            the first failure explains the most - so it is cleared here, at the
            point it stops being true, instead of being reported for the rest of
            the session. */
  if (status.daemon_error_info) {
    free(status.daemon_error_info);
    status.daemon_error_info = NULL;
  }

  status.supported = true;
  status.daemon_pid = pid;
  status.daemon_running = true;

  clock_gettime(CLOCK_MONOTONIC, &daemon_forked_at);

  return true;
}

bool handle_daemon_exit(int pid, long sigchld_status) {
  char status_str[64];
  parse_status(sigchld_status, status_str, sizeof(status_str));

  LOGW("daemon%s pid %d exited: %s", MONITOR_ABI, pid, status_str);
  status.daemon_running = false;

  /* INFO: Resetting the pid lets ensure_daemon_created fork a fresh
            daemon at the next zygote start instead of reporting "already
            running" forever; without it a single daemon crash disabled
            injection until reboot. */
  status.daemon_pid = -1;

  if (!status.daemon_error_info) {
    status.daemon_error_info = strdup(status_str);
    if (!status.daemon_error_info) {
      LOGE("malloc daemon%s error info failed", MONITOR_ABI);

      return false;
    }
  }

  return true;
}

void update_status(const char *message) {
  const struct monitor_status_view view = {
    .state = tracing_state,
    .stop_reason = monitor_stop_reason,
    .root_impl = environment_information.root_impl,
    .daemon_error = status.daemon_error_info,
    .modules = environment_information.modules,
    .modules_len = environment_information.modules_len,
    .supported = status.supported,
    .zygote_injected = status.zygote_injected,
    .daemon_running = status.daemon_running,
  };

  (void)monitor_status_update(&view, message);
}

int send_control_command(enum rezygiskd_command cmd) {
  int sockfd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sockfd == -1) return -1;

  struct sockaddr_un addr = { 0 };

  int socklen = controller_addr(&addr);
  if (socklen == -1) {
    close(sockfd);

    return -1;
  }

  uint8_t cmd_op = cmd;
  ssize_t nsend;
  do {
    nsend = sendto(sockfd, (void *)&cmd_op, sizeof(cmd_op), 0, (struct sockaddr *)&addr, (socklen_t)socklen);
  } while (nsend == -1 && errno == EINTR);

  close(sockfd);

  return nsend != (ssize_t)sizeof(cmd_op) ? -1 : 0;
}
