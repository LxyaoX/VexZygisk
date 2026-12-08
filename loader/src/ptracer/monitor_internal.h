#ifndef MONITOR_INTERNAL_H
#define MONITOR_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "monitor.h"
#include "monitor_status.h"

struct environment_information {
  char *root_impl;
  struct daemon_module *modules;
  uint32_t modules_len;
};

struct rezygiskd_status {
  bool supported;
  bool zygote_injected;
  bool daemon_running;

  pid_t daemon_pid;
  char *daemon_error_info;
};

/* Shared monitor state (defined in monitor.c) */
extern const char *monitor_stop_reason;
extern struct environment_information environment_information;
extern enum ptracer_tracing_state tracing_state;
extern int count_zygote;
extern struct rezygiskd_status status;
extern int monitor_sock_fd;

/* Event loop control (monitor.c) */
void monitor_events_stop(void);

/* Controller socket, daemon lifecycle & status reporting (monitor_ctrl.c) */
bool rezygiskd_listener_init(void);
void rezygiskd_listener_callback(void);
void rezygiskd_listener_stop(void);
bool ensure_daemon_created(void);
bool handle_daemon_exit(int pid, long sigchld_status);
void free_environment_information(void);
void update_status(const char *message);

#endif /* MONITOR_INTERNAL_H */
