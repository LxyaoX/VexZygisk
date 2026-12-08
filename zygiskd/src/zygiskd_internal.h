#ifndef ZYGISKD_INTERNAL_H
#define ZYGISKD_INTERNAL_H

#include <stddef.h>

#define DAEMON_EXCHANGE_TIMEOUT_SECS 3

struct Module {
  char *name;
  int lib_fd;
  int companion;
};

struct Context {
  struct Module *modules;
  size_t len;
};

void module_dir_path(char *out, size_t size, const char *name);
void module_lib_path(char *out, size_t size, const char *name);

void load_modules(struct Context *restrict context);
void free_modules(struct Context *restrict context);
void reload_modules(struct Context *restrict context);

int spawn_companion(char *restrict argv[], char *restrict name, int lib_fd);
void send_daemon_info(const struct Context *restrict context);

#endif /* ZYGISKD_INTERNAL_H */
