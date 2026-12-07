/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Module card and state.json writer backed directly by monitor_status_view. */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <dirent.h>
#include <unistd.h>

#include "utils.h"
#include "zygisk_paths.h"

#include "monitor.h"
#include "monitor_status.h"

static char pre_section[1024];
static char post_section[1024];
static char module_text[2048];

#define PROP_TEXT_MAX (sizeof(pre_section) + sizeof(post_section) + sizeof(module_text) + 1024)

static void append_bounded(char *buf, size_t cap, size_t *off, const char *text) {
  if (*off >= cap) return;

  int written = snprintf(buf + *off, cap - *off, "%s", text);
  if (written > 0) *off += (size_t)written;

  if (*off >= cap) *off = cap - 1;
}

static void str_append_bounded(char *buf, size_t cap, const char *text) {
  size_t off = strlen(buf);

  append_bounded(buf, cap, &off, text);
}

static bool write_file_atomic(const char *path, const char *content) {
  char tmp_path[PATH_MAX];
  int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
  if (n < 0 || (size_t)n >= sizeof(tmp_path)) return false;

  FILE *fp = fopen(tmp_path, "we");
  if (fp == NULL) {
    PLOGE("open %s", tmp_path);

    return false;
  }

  bool ok = fputs(content, fp) != EOF;
  if (fclose(fp) != 0) ok = false;

  if (!ok) {
    unlink(tmp_path);

    return false;
  }

  if (rename(tmp_path, path) != 0) {
    PLOGE("rename %s -> %s", tmp_path, path);
    unlink(tmp_path);

    return false;
  }

  return true;
}

static void build_module_text(const struct monitor_status_view *view) {
  module_text[0] = '\0';

  if (view->modules == NULL || view->modules_len == 0) return;

  size_t off = 0;
  append_bounded(module_text, sizeof(module_text), &off, "Modules: ");

  bool first = true;
  for (uint32_t i = 0; i < view->modules_len && off < sizeof(module_text) - 1; i++) {
    const struct daemon_module *module = &view->modules[i];
    if (module->name == NULL) continue;

    if (!first) append_bounded(module_text, sizeof(module_text), &off, ", ");
    first = false;

    append_bounded(module_text, sizeof(module_text), &off, module->name);
  }

  append_bounded(module_text, sizeof(module_text), &off, " \u00b7 ");
}

static void json_escape_into(char *dst, size_t cap, const char *src) {
  size_t off = 0;

  for (const unsigned char *cursor = (const unsigned char *)src; *cursor != '\0' && off + 1 < cap; cursor++) {
    unsigned char c = *cursor;
    const char *escape = NULL;
    char short_escape[8] = { 0 };

    switch (c) {
      case '"': escape = "\\\""; break;
      case '\\': escape = "\\\\"; break;
      case '\n': escape = "\\n"; break;
      case '\r': escape = "\\r"; break;
      case '\t': escape = "\\t"; break;
      default: {
        if (c < 0x20) {
          snprintf(short_escape, sizeof(short_escape), "\\u%04x", (unsigned)c);
          escape = short_escape;
        }
        break;
      }
    }

    if (escape != NULL) {
      size_t escape_len = strlen(escape);
      if (off + escape_len >= cap) break;

      memcpy(dst + off, escape, escape_len);
      off += escape_len;

      continue;
    }

    dst[off++] = (char)c;
  }

  dst[off] = '\0';
}

static void append_status_text(const struct monitor_status_view *view, char *out, size_t cap) {
  #define STATUS_APPEND(text) str_append_bounded(out, cap, (text))

  const bool injected = view->zygote_injected;

  switch (view->state) {
    case TRACING:
      STATUS_APPEND("✅");
      break;
    case STOPPING:
      STATUS_APPEND(injected ? "⏸" : "⏳");
      break;
    case STOPPED:
      STATUS_APPEND(injected ? "⏸" : "⛔");
      break;
    case EXITING:
      STATUS_APPEND(injected ? "⏸" : "❌");
      break;
  }

  if (view->supported) {
    STATUS_APPEND(", VexZygisk ");
    STATUS_APPEND(MONITOR_ABI);
    STATUS_APPEND("-bit: ");

    if (view->state == TRACING) {
      STATUS_APPEND((injected && view->daemon_running) ? "✅" : "⚠️");
    } else if (injected) {
      STATUS_APPEND("⚠️ injected, but not tracing - a restarted zygote is not injected again (resume from the module action)");
    } else {
      STATUS_APPEND("❌");
    }

    if (!view->daemon_running) {
      if (view->daemon_error) {
        STATUS_APPEND("(VexZygiskd: ");
        STATUS_APPEND(view->daemon_error);
        STATUS_APPEND(")");
      } else {
        STATUS_APPEND("(VexZygiskd: not running)");
      }
    }
  }

  if (view->state != TRACING && view->stop_reason != NULL) {
    STATUS_APPEND(" — ");
    STATUS_APPEND(view->stop_reason);
  }

  #undef STATUS_APPEND
}

static bool write_state_json(const struct monitor_status_view *view) {
  if (view->root_impl == NULL) {
    if (remove(ZYGISK_STATE_JSON) == -1 && errno != ENOENT) {
      PLOGE("failed to remove state.json");
    }

    return true;
  }

  char tmp_path[PATH_MAX];
  int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", ZYGISK_STATE_JSON);
  if (n < 0 || (size_t)n >= sizeof(tmp_path)) return false;

  FILE *json = fopen(tmp_path, "we");
  if (json == NULL) {
    PLOGE("failed to open %s", tmp_path);

    return false;
  }

  char root_impl_json[256];
  json_escape_into(root_impl_json, sizeof(root_impl_json), view->root_impl);

  fprintf(json, "{\n");
  fprintf(json, "  \"root\": \"%s\",\n", root_impl_json);

  fprintf(json, "  \"monitor\": {\n");
  fprintf(json, "    \"state\": %d", view->state);

  if (view->stop_reason) {
    char reason_json[256];
    json_escape_into(reason_json, sizeof(reason_json), view->stop_reason);

    fprintf(json, ",\n    \"reason\": \"%s\"\n", reason_json);
  } else {
    fprintf(json, "\n");
  }

  fprintf(json, view->supported ? "  },\n" : "  }\n");

  if (view->supported) {
    char reason_json[256];
    if (view->daemon_error) json_escape_into(reason_json, sizeof(reason_json), view->daemon_error);

    fprintf(json, "  \"rezygiskd\": {\n");
    fprintf(json, "    \"%s\": {\n", MONITOR_ABI);
    fprintf(json, "      \"state\": %d,\n", view->daemon_running);
    if (view->daemon_error) fprintf(json, "      \"reason\": \"%s\",\n", reason_json);
    fprintf(json, "      \"modules\": [");

    if (view->modules) {
      for (uint32_t i = 0; i < view->modules_len; i++) {
        const struct daemon_module *module = &view->modules[i];

        if (i > 0) fprintf(json, ", ");

        char module_json[256];
        json_escape_into(module_json, sizeof(module_json), module->name ? module->name : "");

        fprintf(json, "{\"id\": \"%s\"}", module_json);
      }
    }

    fprintf(json, "]\n");
    fprintf(json, "    }\n");
    fprintf(json, "  },\n");

    fprintf(json, "  \"zygote\": {\n");
    fprintf(json, "    \"%s\": %d\n", MONITOR_ABI, view->zygote_injected);
    fprintf(json, "  }\n");
  }

  fprintf(json, "}\n");

  bool ok = !ferror(json);
  if (fclose(json) != 0) ok = false;

  if (!ok || rename(tmp_path, ZYGISK_STATE_JSON) != 0) {
    if (ok) PLOGE("rename %s -> %s", tmp_path, ZYGISK_STATE_JSON);
    unlink(tmp_path);

    return false;
  }

  return true;
}

static bool prop_holds(const char *text) {
  FILE *prop = fopen(ZYGISK_MODULE_PROP, "re");
  if (prop == NULL) return false;

  char current[PROP_TEXT_MAX];
  const size_t got = fread(current, 1, sizeof(current) - 1, prop);
  const bool longer = fgetc(prop) != EOF;

  fclose(prop);

  current[got] = '\0';

  return !longer && got == strlen(text) && memcmp(current, text, got) == 0;
}

bool monitor_status_update(const struct monitor_status_view *view, const char *message) {
  build_module_text(view);

  char status_text[512] = "Monitor: ";
  if (message == NULL) append_status_text(view, status_text, sizeof(status_text));

  char wanted[PROP_TEXT_MAX];
  const int written = snprintf(wanted, sizeof(wanted), "%s[%s] %s%s",
                               pre_section, message ? message : status_text,
                               module_text, post_section);

  if (written < 0 || (size_t)written >= sizeof(wanted)) {
    LOGE("status line does not fit the property buffer");

    return false;
  }

  if (prop_holds(wanted)) return true;

  if (!write_file_atomic(ZYGISK_MODULE_PROP, wanted)) return false;

  if (message != NULL) return true;

  if (!write_state_json(view)) return false;

  LOGI("status updated: %s", status_text);

  return true;
}

/* Strip any leading "[<status>] <Modules: ... · >" prefix left by an earlier monitor. */
static void strip_written_status(char *tail) {
  for (int pass = 0; pass < 8; pass++) {
    if (tail[0] != '[') return;

    char *closing = strchr(tail, ']');
    if (closing == NULL) return;

    char *rest = closing + 1;
    if (*rest == ' ') rest++;

    if (strncmp(rest, "Modules: ", sizeof("Modules: ") - 1) == 0) {
      char *separator = strstr(rest, " \u00b7 ");
      if (separator == NULL) return;

      rest = separator + sizeof(" \u00b7 ") - 1;
    }

    memmove(tail, rest, strlen(rest) + 1);
  }
}

bool monitor_status_prepare(void) {
  pre_section[0] = '\0';
  post_section[0] = '\0';

  FILE *orig_prop = fopen(ZYGISK_MODULE_PROP, "re");
  if (orig_prop == NULL) {
    PLOGE("failed to open orig prop");

    return false;
  }

  bool after_description = false;
  char line[1024];

  while (fgets(line, sizeof(line), orig_prop) != NULL) {
    if (strncmp(line, "description=", strlen("description=")) == 0) {
      const size_t tag_len = strlen("description=");

      str_append_bounded(pre_section, sizeof(pre_section), "description=");
      strip_written_status(line + tag_len);
      str_append_bounded(post_section, sizeof(post_section), line + tag_len);

      after_description = true;

      continue;
    }

    if (after_description) str_append_bounded(post_section, sizeof(post_section), line);
    else str_append_bounded(pre_section, sizeof(pre_section), line);
  }

  fclose(orig_prop);

  return true;
}
