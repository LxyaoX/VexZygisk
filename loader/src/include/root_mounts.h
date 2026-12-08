#ifndef ROOT_MOUNTS_H
#define ROOT_MOUNTS_H

/* Shared mountinfo parser and root-trace matching rules for loader/unmount.c
   and zygiskd/utils.c so both walkers revert the exact same mount set. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MOUNT_SOURCE_LOOP "/dev/block/loop"
#define ROOT_MODULES_DIR "/data/adb/modules"
#define ROOT_MODULES_ROOT "/adb/modules"

#define MOUNT_FIELD_MAX 4096
#define MOUNT_TYPE_MAX 128

struct mount_entry {
  unsigned int id;
  char *root;
  char *target;
  char *source;
};

/* Decode kernel octal escapes (\040, \011, \012, \134) in mountinfo paths in place. */
static inline void mount_unescape_octal(char *s) {
  char *dst = s;
  for (const char *src = s; *src != '\0'; src++) {
    if (src[0] == '\\' &&
        src[1] >= '0' && src[1] <= '3' &&
        src[2] >= '0' && src[2] <= '7' &&
        src[3] >= '0' && src[3] <= '7') {
      unsigned int val = (unsigned int)(src[1] - '0') * 64u +
                         (unsigned int)(src[2] - '0') * 8u +
                         (unsigned int)(src[3] - '0');
      *dst++ = (char)val;
      src += 3;
    } else {
      *dst++ = *src;
    }
  }
  *dst = '\0';
}

static inline bool mount_next_token(const char **cursor, char *out, size_t out_cap) {
  const char *p = *cursor;
  while (*p == ' ' || *p == '\t') p++;
  if (*p == '\0') return false;

  const char *start = p;
  while (*p != '\0' && *p != ' ' && *p != '\t') p++;
  size_t len = (size_t)(p - start);
  if (len == 0) return false;

  if (out != NULL && out_cap > 0) {
    if (len >= out_cap) len = out_cap - 1u;
    memcpy(out, start, len);
    out[len] = '\0';
  }

  *cursor = p;
  return true;
}

/* Split one mountinfo line in place without sscanf:
     id parent_id major:minor root target opts ... - fstype source super_opts */
static inline bool mount_entry_split(char *line, unsigned int *id,
                                     char *root, char *target,
                                     char *type, char *source) {
  char *separator = strstr(line, " - ");
  if (separator == NULL) return false;

  *separator = '\0';

  const char *p = line;
  while (*p == ' ' || *p == '\t') p++;
  if (*p < '0' || *p > '9') return false;

  unsigned int parsed_id = 0;
  for (; *p >= '0' && *p <= '9'; p++) {
    parsed_id = parsed_id * 10u + (unsigned int)(*p - '0');
  }
  if (*p != ' ' && *p != '\t') return false;

  /* Skip parent_id and major:minor, then read root and target. */
  if (!mount_next_token(&p, NULL, 0)) return false;
  if (!mount_next_token(&p, NULL, 0)) return false;
  if (!mount_next_token(&p, root, MOUNT_FIELD_MAX)) return false;
  if (!mount_next_token(&p, target, MOUNT_FIELD_MAX)) return false;

  const char *q = separator + 3;
  if (!mount_next_token(&q, type, MOUNT_TYPE_MAX)) return false;
  if (!mount_next_token(&q, source, MOUNT_FIELD_MAX)) return false;

  mount_unescape_octal(root);
  mount_unescape_octal(target);
  mount_unescape_octal(source);

  *id = parsed_id;
  return true;
}

/* True when `path` equals `prefix` or sits directly underneath it. */
static inline bool mount_path_at_or_under(const char *path, const char *prefix) {
  size_t len = strlen(prefix);

  if (strncmp(path, prefix, len) != 0) return false;

  char next = path[len];

  return next == '\0' || next == '/';
}

static inline bool mount_is_module_loop_source(const char *target, const char *source) {
#ifdef ROOT_IMPL_APATCH
  (void) target;
  (void) source;

  return false;
#else
  return strcmp(target, ROOT_MODULES_DIR) == 0 &&
         strncmp(source, MOUNT_SOURCE_LOOP, strlen(MOUNT_SOURCE_LOOP)) == 0;
#endif
}

static inline const char *mount_find_loop_source(const struct mount_entry *entries, size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (!mount_is_module_loop_source(entries[i].target, entries[i].source)) continue;

    return entries[i].source;
  }

  return NULL;
}

#ifdef ROOT_IMPL_APATCH
  static const char *const kRootSources[] = { "APatch", "kpatch" };
  #define ROOT_SOURCE_COUNT 2
#else
  static const char *const kRootSources[] = { "KSU" };
  #define ROOT_SOURCE_COUNT 1
#endif

static inline bool mount_carries_root_trace(const char *root, const char *target,
                                            const char *source, const char *loop_source) {
  if (mount_path_at_or_under(root, ROOT_MODULES_ROOT)) return true;
  if (mount_path_at_or_under(target, ROOT_MODULES_DIR)) return true;

  for (size_t i = 0; i < ROOT_SOURCE_COUNT; i++) {
    if (strcmp(source, kRootSources[i]) == 0) return true;
  }

  return loop_source != NULL && strcmp(source, loop_source) == 0;
}

#endif /* ROOT_MOUNTS_H */
