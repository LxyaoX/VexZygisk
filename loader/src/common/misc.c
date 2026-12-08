#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <limits.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <ctype.h>
#include <fcntl.h>

#include <unistd.h>

#include "logging.h"
#include "socket_utils.h"

#include "misc.h"

int parse_int(const char *str) {
  if (*str == '\0') return -1;

  int val = 0;
  for (const char *c = str; *c; c++) {
    if (*c > '9' || *c < '0') return -1;
    if (val > (INT_MAX - (*c - '0')) / 10) return -1;

    val = val * 10 + (*c - '0');
  }

  return val;
}

struct kernel_version parse_kversion(void) {
  struct utsname uts;
  if (uname(&uts) == -1) {
    PLOGE("uname");

    return (struct kernel_version) { 0 };
  }

  struct kernel_version version;
  if (sscanf(uts.release, "%hhu.%u.%u", &version.major, &version.minor, &version.patch) != 3) {
    LOGE("Failed to parse kernel version");

    return (struct kernel_version) { 0 };
  }

  return version;
}

static inline bool parse_hex_u64(const char **cursor, uint64_t *out) {
  const char *p = *cursor;
  uint64_t val = 0;
  bool any = false;

  for (;; p++) {
    unsigned char c = (unsigned char)*p;
    uint64_t digit;
    if (c >= '0' && c <= '9') digit = (uint64_t)(c - '0');
    else if (c >= 'a' && c <= 'f') digit = (uint64_t)(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') digit = (uint64_t)(c - 'A' + 10);
    else break;

    val = (val << 4) | digit;
    any = true;
  }

  if (!any) return false;
  *cursor = p;
  *out = val;
  return true;
}

static inline bool parse_dec_u64(const char **cursor, uint64_t *out) {
  const char *p = *cursor;
  uint64_t val = 0;
  bool any = false;

  for (; *p >= '0' && *p <= '9'; p++) {
    val = val * 10u + (uint64_t)(*p - '0');
    any = true;
  }

  if (!any) return false;
  *cursor = p;
  *out = val;
  return true;
}

/* Fast /proc/<pid>/maps parser; entry->path borrows into `line`. */
static bool parse_maps_line(char *line, struct map_entry *entry) {
  const char *p = line;
  uint64_t start = 0, end = 0, offset = 0, dev_major = 0, dev_minor = 0, inode = 0;

  if (!parse_hex_u64(&p, &start) || *p != '-') return false;
  p++;
  if (!parse_hex_u64(&p, &end) || *p != ' ') return false;
  while (*p == ' ') p++;

  if (p[0] == '\0' || p[1] == '\0' || p[2] == '\0' || p[3] == '\0') return false;
  int perms_bit = 0;
  if (p[0] == 'r') perms_bit |= PROT_READ;
  if (p[1] == 'w') perms_bit |= PROT_WRITE;
  if (p[2] == 'x') perms_bit |= PROT_EXEC;
  bool is_private = (p[3] == 'p');
  p += 4;

  if (*p != ' ') return false;
  while (*p == ' ') p++;

  if (!parse_hex_u64(&p, &offset) || *p != ' ') return false;
  while (*p == ' ') p++;

  if (!parse_hex_u64(&p, &dev_major) || *p != ':') return false;
  p++;
  if (!parse_hex_u64(&p, &dev_minor) || *p != ' ') return false;
  while (*p == ' ') p++;

  if (!parse_dec_u64(&p, &inode)) return false;
  while (*p == ' ' || *p == '\t') p++;

  char *path = (char *)p;
  char *nl = strchr(path, '\n');
  if (nl != NULL) *nl = '\0';

  *entry = (struct map_entry) {
    .start = (uintptr_t)start,
    .end = (uintptr_t)end,
    .perms = perms_bit,
    .is_private = is_private,
    .offset = (uintptr_t)offset,
    .dev = makedev((unsigned int)dev_major, (unsigned int)dev_minor),
    .inode = (ino_t)inode,
    .path = path
  };

  return true;
}

static bool walk_maps_stream(FILE *fp, maps_visitor visit, void *userdata) {
  char *line = NULL;
  size_t line_capacity = 0;

  /* getline sets ENOMEM without setting ferror(), so check both. */
  errno = 0;

  while (getline(&line, &line_capacity, fp) != -1) {
    struct map_entry entry;

    if (!parse_maps_line(line, &entry)) continue;

    if (!visit(&entry, userdata)) break;
  }

  bool complete = !ferror(fp) && errno != ENOMEM;
  if (!complete) PLOGE("read a maps stream");

  free(line);

  return complete;
}

struct collect_state {
  struct maps_info *info;
  size_t capacity;
  bool failed;
};

static bool collect_map(const struct map_entry *map, void *userdata) {
  struct collect_state *state = userdata;

  if (state->info->length >= state->capacity) {
    if (state->capacity > SIZE_MAX / 2 / sizeof(struct map_entry)) {
      state->failed = true;

      return false;
    }
    size_t capacity = state->capacity * 2;

    struct map_entry *grown = realloc(state->info->maps, capacity * sizeof(struct map_entry));
    if (grown == NULL) {
      PLOGE("reallocate (extend: %zu -> %zu) memory for maps", state->capacity, capacity);

      state->failed = true;

      return false;
    }

    state->info->maps = grown;
    state->capacity = capacity;
  }

  char *path = strdup(map->path);
  if (path == NULL) {
    PLOGE("allocate memory for map path");

    state->failed = true;

    return false;
  }

  state->info->maps[state->info->length] = *map;
  state->info->maps[state->info->length].path = path;
  state->info->length++;

  return true;
}

static struct maps_info *parse_maps_stream(FILE *fp) {
  struct maps_info *info = calloc(1, sizeof(struct maps_info));
  if (info == NULL) {
    PLOGE("allocate memory");

    return NULL;
  }

  const size_t initial_cap = 128;
  info->maps = malloc(initial_cap * sizeof(struct map_entry));
  if (info->maps == NULL) {
    PLOGE("allocate memory for maps");

    free(info);

    return NULL;
  }

  struct collect_state state = { .info = info, .capacity = initial_cap };

  bool walked = walk_maps_stream(fp, collect_map, &state);
  if (!walked || state.failed) {
    free_maps(info);

    return NULL;
  }

  if (info->length == 0) {
    LOGE("Failed to find any maps");

    free_maps(info);

    return NULL;
  }

  struct map_entry *tmp_maps = realloc(info->maps, info->length * sizeof(struct map_entry));
  if (tmp_maps == NULL)
    PLOGE("reallocate (reduce: %zu -> %zu) memory for maps", state.capacity, info->length);
  else info->maps = tmp_maps;

  return info;
}

typedef bool (*maps_stream_fn)(FILE *fp, void *userdata);

static void reap_child(pid_t pid) {
  while (waitpid(pid, NULL, 0) == -1 && errno == EINTR) {}
}

static void maps_child_send_fd(const char *pid, int sock) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%s/maps", pid);

  int maps_file = open(path, O_RDONLY | O_CLOEXEC);
  if (maps_file < 0) {
    LOGE("Failed to open %s", path);

    uint8_t byte = 0;
    (void)write_loop(sock, &byte, sizeof(byte));
    close(sock);

    _exit(EXIT_FAILURE);
  }

  if (write_fd(sock, maps_file) < 0) {
    LOGE("Failed to write file descriptor to socket");

    close(maps_file);
    close(sock);

    _exit(EXIT_FAILURE);
  }

  uint8_t done = 0;
  (void)read_loop(sock, &done, sizeof(done));

  close(maps_file);
  close(sock);

  _exit(EXIT_SUCCESS);
}

/* Read /proc/<pid>/maps from a short-lived clone so the target's maps atime stays untouched. */
static bool with_maps_stream(const char *pid, maps_stream_fn callback, void *userdata) {
  int sockets[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) < 0) {
    LOGE("Failed to create socket pair");

    return false;
  }

  int ppid = clone(NULL, NULL, SIGCHLD, NULL);
  if (ppid == -1) {
    LOGE("Failed to clone process");

    close(sockets[0]);
    close(sockets[1]);

    return false;
  }

  if (ppid == 0) {
    close(sockets[0]);
    maps_child_send_fd(pid, sockets[1]);
    _exit(EXIT_FAILURE);
  }

  close(sockets[1]);

  int fd = read_fd(sockets[0]);
  if (fd < 0) {
    LOGE("Failed to read file descriptor from socket");

    close(sockets[0]);
    reap_child(ppid);

    return false;
  }

  FILE *fp = fdopen(fd, "r");
  if (fp == NULL) {
    LOGE("Failed to open file descriptor as FILE");

    close(fd);
    close(sockets[0]);
    reap_child(ppid);

    return false;
  }

  bool ok = callback(fp, userdata);

  uint8_t done = 1;
  (void)write_loop(sockets[0], &done, sizeof(done));

  fclose(fp);
  close(sockets[0]);
  reap_child(ppid);

  return ok;
}

static bool collect_maps(FILE *fp, void *userdata) {
  struct maps_info **out = userdata;

  *out = parse_maps_stream(fp);

  return *out != NULL;
}

struct maps_info *parse_maps_safe(const char *pid) {
  struct maps_info *info = NULL;

  if (!with_maps_stream(pid, collect_maps, &info)) return NULL;

  return info;
}

struct scan_state {
  maps_visitor visit;
  void *userdata;
};

static bool walk_maps(FILE *fp, void *userdata) {
  struct scan_state *state = userdata;

  return walk_maps_stream(fp, state->visit, state->userdata);
}

bool scan_maps_safe(const char *pid, maps_visitor visit, void *userdata) {
  struct scan_state state = { .visit = visit, .userdata = userdata };

  return with_maps_stream(pid, walk_maps, &state);
}

struct maps_info *parse_maps(const char *pid) {
  char path[(sizeof("/proc//maps") - 1) + 10 + 1];
  snprintf(path, sizeof(path), "/proc/%s/maps", pid);

  FILE *fp = fopen(path, "re");
  if (fp == NULL) {
    PLOGE("Failed to open %s", path);

    return NULL;
  }

  struct maps_info *info = parse_maps_stream(fp);

  fclose(fp);

  return info;
}

void free_maps(struct maps_info *maps) {
  if (maps == NULL) return;

  for (size_t i = 0; i < maps->length; i++) {
    free(maps->maps[i].path);
  }

  free(maps->maps);
  free(maps);
}
