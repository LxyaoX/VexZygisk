#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <sys/mman.h>

#include <csoloader.h>
#include <plti.h>

#include "daemon.h"
#include "logging.h"
#include "misc.h"
#include "hook_internal.h"

struct plt_hook_entry {
  const char *lib_path;
  const char *symbol;
  void *new_func;
  void **backup;
};

bool has_abandoned_modules = false;

static struct plt_hook_entry *plt_hook_list = NULL;
static size_t plt_hook_list_count = 0;
static size_t plt_hook_list_cap = 0;

static struct rezygisk_module *zygisk_modules = NULL;
static size_t zygisk_module_length = 0;

static bool plt_hook_list_add(const char *lib_path, const char *symbol, void *new_func, void **backup) {
  if (plt_hook_list_count == plt_hook_list_cap) {
    size_t next_cap = plt_hook_list_cap == 0 ? 16 : plt_hook_list_cap * 2;
    if (next_cap > SIZE_MAX / sizeof(struct plt_hook_entry)) return false;

    struct plt_hook_entry *new_plt_hook_list = realloc(plt_hook_list, next_cap * sizeof(struct plt_hook_entry));
    if (!new_plt_hook_list) {
      LOGE("Failed to reallocate buffer for PLT hook list");

      return false;
    }

    plt_hook_list = new_plt_hook_list;
    plt_hook_list_cap = next_cap;
  }

  plt_hook_list[plt_hook_list_count].lib_path = lib_path;
  plt_hook_list[plt_hook_list_count].symbol = symbol;
  plt_hook_list[plt_hook_list_count].new_func = new_func;
  plt_hook_list[plt_hook_list_count].backup = backup;
  plt_hook_list_count++;

  return true;
}

void reset_module_table_in_child(void) {
  for (size_t i = 0; i < zygisk_module_length; i++) {
    memset(&zygisk_modules[i], 0, sizeof(zygisk_modules[i]));
  }
  zygisk_module_length = 0;
}

/* INFO: Module registration and API functions */
static void api_plt_hook_register(const char *regex, const char *symbol, void *fn, void **backup) {
  if (!g_ctx || !regex || !symbol || !fn) return;

  regex_t re;
  if (regcomp(&re, regex, REG_NOSUB) != 0) return;

  /* INFO: Copied before the lock, and its failure handled here rather than
            left to the hooking pass: a NULL symbol would reach the strcmp that
            matches registrations against modules and dereference it. A failed
            copy also has to give the compiled regex back, which the early
            return used to skip. */
  char *symbol_copy = strdup(symbol);
  if (symbol_copy == NULL) {
    PLOGE("copy the symbol name");

    regfree(&re);

    return;
  }

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  /* INFO: Capacity is rechecked under the lock, right before the write. Two
            threads racing the last slot both saw spare room in the cheap check
            above; without this the second writes register_info[MAX_REGISTER_INFO]
            and corrupts the adjacent ignore_info array. The callers release the
            resources they prepared when the slot is gone. */
  if (g_ctx->register_info_count >= MAX_REGISTER_INFO) {
    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    regfree(&re);
    free(symbol_copy);

    return;
  }

  g_ctx->register_info[g_ctx->register_info_count].regex = re;
  g_ctx->register_info[g_ctx->register_info_count].symbol = symbol_copy;
  g_ctx->register_info[g_ctx->register_info_count].callback = fn;
  g_ctx->register_info[g_ctx->register_info_count].backup = backup;
  g_ctx->register_info_count++;

  pthread_mutex_unlock(&g_ctx->hook_info_lock);
}

static void api_plt_hook_exclude(const char *regex, const char *symbol) {
  if (!g_ctx || !regex) return;

  regex_t re;
  if (regcomp(&re, regex, REG_NOSUB) != 0) return;

  char *symbol_copy = NULL;
  if (symbol) {
    symbol_copy = strdup(symbol);
    if (!symbol_copy) {
      PLOGE("copy the excluded symbol name");
      regfree(&re);

      return;
    }
  }

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  /* INFO: Same lock-time recheck as the registration side, for the same race. */
  if (g_ctx->ignore_info_count >= MAX_IGNORE_INFO) {
    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    regfree(&re);
    free(symbol_copy);

    return;
  }

  g_ctx->ignore_info[g_ctx->ignore_info_count].regex = re;
  g_ctx->ignore_info[g_ctx->ignore_info_count].symbol = symbol_copy;
  g_ctx->ignore_info_count++;

  pthread_mutex_unlock(&g_ctx->hook_info_lock);
}

/* INFO: The two teardown branches free the same module table and PLTI state;
            keeping the pair in one place stops one branch from forgetting it. */
void release_module_table(void) {
  free(zygisk_modules);
  zygisk_modules = NULL;
  zygisk_module_length = 0;

  plti_deinit(&plti_ctx);
}

/* INFO: Drops every pending PLT registration; both lists live in the context
           and carry compiled regexes plus duplicated strings. */
void clear_hook_info(struct zygisk_context *ctx) {
  for (size_t i = 0; i < ctx->register_info_count; i++) {
    regfree(&ctx->register_info[i].regex);
    free(ctx->register_info[i].symbol);
  }
  ctx->register_info_count = 0;

  for (size_t i = 0; i < ctx->ignore_info_count; i++) {
    regfree(&ctx->ignore_info[i].regex);
    free(ctx->ignore_info[i].symbol);
  }
  ctx->ignore_info_count = 0;
}

/* INFO: Releases the v4 deferred PLT hook list; the paths and symbols were
           duplicated at registration time, the rest are borrowed pointers. */
void free_plt_hook_list(void) {
  if (plt_hook_list == NULL) return;

  for (size_t i = 0; i < plt_hook_list_count; i++) {
    free((void *)plt_hook_list[i].lib_path);
    free((void *)plt_hook_list[i].symbol);
  }

  free(plt_hook_list);
  plt_hook_list = NULL;
  plt_hook_list_count = 0;
  plt_hook_list_cap = 0;
}

/* Shared maps snapshot reused across a batch of v4 PLT hook registrations until commit. */
static struct maps_info *plt_hook_maps_cache = NULL;

static struct maps_info *plt_hook_take_maps(bool refresh) {
  if (refresh || plt_hook_maps_cache == NULL) {
    struct maps_info *fresh = parse_maps_safe("self");
    if (fresh == NULL) return NULL;

    if (plt_hook_maps_cache != NULL) free_maps(plt_hook_maps_cache);
    plt_hook_maps_cache = fresh;
  }

  return plt_hook_maps_cache;
}

void plt_hook_forget_maps(void) {
  if (plt_hook_maps_cache == NULL) return;

  free_maps(plt_hook_maps_cache);
  plt_hook_maps_cache = NULL;
}

static bool plt_hook_commit_visitor(const struct map_entry *map, void *userdata) {
  if (map->path == NULL || map->offset != 0 || !map->is_private || !(map->perms & PROT_READ)) {
    return true;
  }

  bool *any_failed = (bool *)userdata;
  for (size_t r = 0; r < g_ctx->register_info_count; r++) {
    struct register_info *reg = &g_ctx->register_info[r];
    if (regexec(&reg->regex, map->path, 0, NULL, 0) != 0) continue;

    bool ignored = false;
    for (size_t ig = 0; ig < g_ctx->ignore_info_count; ig++) {
      struct ignore_info *ign = &g_ctx->ignore_info[ig];
      if (regexec(&ign->regex, map->path, 0, NULL, 0) != 0) continue;
      if (ign->symbol && strcmp(ign->symbol, reg->symbol) != 0) continue;

      ignored = true;

      break;
    }

    if (!ignored && !plti_add_hook(&plti_ctx, map->path, reg->symbol, reg->callback, reg->backup)) {
      LOGE("Failed to register PLT hook for %s in %s", reg->symbol, map->path);

      *any_failed = true;
    }
  }

  return true;
}

static bool api_plt_hook_commit(void) {
  if (!g_ctx) return false;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  if (g_ctx->register_info_count == 0) {
    plt_hook_forget_maps();
    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    return false;
  }

  bool any_failed = false;
  if (!scan_maps_safe("self", plt_hook_commit_visitor, &any_failed)) {
    LOGE("Failed to scan maps for self");

    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    return false;
  }

  clear_hook_info(g_ctx);
  plt_hook_forget_maps();

  pthread_mutex_unlock(&g_ctx->hook_info_lock);

  return !any_failed;
}

static void api_plt_hook_register_v4(dev_t dev, ino_t inode, const char *symbol, void *fn, void **backup) {
  if (!g_ctx || !symbol || !fn) return;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  uintptr_t lib_start = 0;
  const char *lib_path = NULL;

  for (int attempt = 0; attempt < 2 && lib_path == NULL; attempt++) {
    struct maps_info *maps = plt_hook_take_maps(attempt == 1);
    if (maps == NULL) {
      LOGE("Failed to scan maps for plt_hook_register_v4");
      pthread_mutex_unlock(&g_ctx->hook_info_lock);

      return;
    }

    for (size_t k = 0; k < maps->length; k++) {
      struct map_entry *entry = &maps->maps[k];
      if (entry->dev != dev || entry->inode != inode) continue;

      lib_start = entry->start;
      lib_path = entry->path;

      break;
    }

    if (lib_path == NULL) plt_hook_forget_maps();
  }

  if (!lib_path) {
    LOGE("Failed to find library with dev %zu and inode %zu for hook %s", (size_t)dev, (size_t)inode, symbol);
    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    return;
  }

  char *lib_path_copy = strdup(lib_path);
  char *symbol_copy = strdup(symbol);
  if (!lib_path_copy || !symbol_copy) {
    LOGE("Failed to duplicate hook metadata for %s", symbol);
    free(lib_path_copy);
    free(symbol_copy);
    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    return;
  }

  if (!plti_add_manual_lib(&plti_ctx, lib_path_copy, lib_start)) {
    LOGE("Failed to add manual library for hook %s: %s", symbol, lib_path_copy);
    free(lib_path_copy);
    free(symbol_copy);
    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    return;
  }

  if (!plt_hook_list_add(lib_path_copy, symbol_copy, fn, backup)) {
    LOGE("Failed to add plt_hook entry for %s in %s", symbol, lib_path_copy);
    free(lib_path_copy);
    free(symbol_copy);
  }

  pthread_mutex_unlock(&g_ctx->hook_info_lock);
}

static void api_exempt_fd(int fd) {
  if (!g_ctx) return;

  if (FLAG_GET(g_ctx, POST_SPECIALIZE) || FLAG_GET(g_ctx, SKIP_FD_SANITIZATION)) return;
  if (!FLAG_GET(g_ctx, APP_FORK_AND_SPECIALIZE)) return;

  /* INFO: Said rather than swallowed: a module that asks after the limit, or
            outside the one path the exemption can act on, loses the fd with
            no other signal than the fd closing later. */
  if (g_ctx->exempted_fds_count >= MAX_EXEMPTED_FDS) {
    LOGW("exempt_fd(%d) refused: the exemption table is full", fd);

    return;
  }

  g_ctx->exempted_fds[g_ctx->exempted_fds_count++] = fd;
}

static bool api_plt_hook_commit_v4(void) {
  if (!g_ctx) return false;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  bool any_failed = false;
  for (size_t i = 0; i < plt_hook_list_count; i++) {
    struct plt_hook_entry *entry = &plt_hook_list[i];
    if (!plti_add_hook(&plti_ctx, entry->lib_path, entry->symbol, entry->new_func, entry->backup)) {
      LOGE("Failed to register plt_hook \"%s\" in %s with PLTI", entry->symbol, entry->lib_path);

      any_failed = true;
    }
  }

  free_plt_hook_list();
  plt_hook_forget_maps();

  pthread_mutex_unlock(&g_ctx->hook_info_lock);

  return !any_failed;
}

/* INFO: Avoid common mistakes of not utilizing implementation member (impl) when calling
           any Zygisk API functions by logging that error. */
#define RZID_MAGIC ('R' + 'Z' + 'I' + 'D')
#define ENCODE_ID(id) ((void *)((size_t)(id) + RZID_MAGIC))
#define DECODE_ID(ptr) ((size_t)(ptr) - RZID_MAGIC)

/* INFO: Decodes an encoded module id into its index, or SIZE_MAX when the
           caller passed something that was never handed out. */
static size_t decode_module_id(void *id) {
  if ((size_t)id < RZID_MAGIC || DECODE_ID(id) >= zygisk_module_length) {
    LOGE("Invalid (encoded) module id %zu", (size_t)id);

    return SIZE_MAX;
  }

  return DECODE_ID(id);
}

static int api_connect_companion(void *id) {
  if (!g_ctx) return -1;

  size_t index = decode_module_id(id);
  if (index == SIZE_MAX) return -1;

  return rezygiskd_connect_companion(index);
}

static void api_set_option(void *id, enum rezygisk_options opt) {
  if (!g_ctx) return;

  size_t index = decode_module_id(id);
  if (index == SIZE_MAX) return;

  switch (opt) {
    case FORCE_DENYLIST_UNMOUNT: {
      FLAG_SET(g_ctx, DO_REVERT_UNMOUNT);

      break;
    }
    case DLCLOSE_MODULE_LIBRARY: {
      struct rezygisk_module *m_lib = &zygisk_modules[index];
      m_lib->unload = true;

      break;
    }
  }
}

static int api_get_module_dir(void *id) {
  if (!g_ctx) return -1;

  size_t index = decode_module_id(id);
  if (index == SIZE_MAX) return -1;

  return rezygiskd_get_module_dir(index);
}

static uint32_t api_get_flags(void) {
  if (!g_ctx) return 0;

  return (g_ctx->info_flags & ~PRIVATE_MASK);
}

static bool rezygisk_module_register(struct rezygisk_api *api, struct rezygisk_abi const *target_module) {
  if (!g_ctx || !api || !target_module || target_module->api_version > REZYGISK_API_VERSION) return false;

  LOGD("Registering module with API version %ld", target_module->api_version);

  size_t index = decode_module_id(api->impl);
  if (index == SIZE_MAX) return false;

  struct rezygisk_module *m = &zygisk_modules[index];
  m->abi = *target_module;
  m->api = *api;

  api->hook_jni_native_methods = hook_jni_methods;
  if (target_module->api_version >= 4) {
    api->plt_hook_register_v4 = api_plt_hook_register_v4;
    api->exempt_fd = api_exempt_fd;
    api->plt_hook_commit = api_plt_hook_commit_v4;
  } else {
    api->plt_hook_register = api_plt_hook_register;
    api->plt_hook_exclude = api_plt_hook_exclude;
    api->plt_hook_commit = api_plt_hook_commit;
  }

  api->connect_companion = api_connect_companion;
  api->set_option = api_set_option;

  if (target_module->api_version >= 2) {
    api->get_module_dir = api_get_module_dir;
    api->get_flags = api_get_flags;
  }

  return true;
}

bool load_modules_only(void) {
  struct zygisk_modules ms;
  if (!rezygiskd_read_modules(&ms)) {
    LOGE("Failed to read modules from VexZygiskd");

    return false;
  }

  /* INFO: The daemon hands over its full slot range, empty paths standing for
            tombstoned slots (a module removed while zygotes already hold
            indexes into the list). Slots are kept aligned with the daemon's
            array - api.impl encodes the slot index, which is what
            RequestCompanionSocket and GetModuleDir are addressed with - so
            dead slots stay in place and are simply never called. */
  zygisk_module_length = 0;

  if (ms.modules_count == 0) {
    zygisk_modules = NULL;

    free_modules(&ms);

    return true;
  }

  zygisk_modules = (struct rezygisk_module *)calloc(ms.modules_count, sizeof(struct rezygisk_module));
  if (!zygisk_modules) {
    LOGE("Failed to allocate memory for modules");

    free_modules(&ms);

    return false;
  }

  /* INFO: The length is only allowed to grow past zero once the array exists:
            hook_unloader carries on when this load fails, and a non-zero
            length with a NULL array would crash the first fork in the module
            loop. */
  zygisk_module_length = ms.modules_count;

  /* INFO: Failure symmetry, reviewed: csoloader keeps no reference count,
            so a load that fails inside csoloader_load has mapped nothing and
            needs no release, while a library that loads but then misses its
            entry point is explicitly csoloader_unload'ed below. */
  for (size_t i = 0; i < ms.modules_count; i++) {
    const char *lib_path = ms.modules[i];

    if (lib_path == NULL || lib_path[0] == '\0') continue;

    if (!csoloader_load(&zygisk_modules[i].lib, lib_path)) {
      LOGE("Failed to load module [%s]", lib_path);

      /* INFO: In case a module failed to load, update the list of available modules
           in VexZygiskd to avoid a mismatch between the loaded modules in VexZygisk
           Zygote library and the available modules in VexZygiskd. The daemon
           tombstones in place, so the slot index needs no offset. */
      rezygiskd_remove_module(i);

      continue;
    }

    void *entry = csoloader_get_symbol(&zygisk_modules[i].lib, "zygisk_module_entry");
    if (!entry) {
      LOGE("Failed to find entry point in module [%s]", lib_path);

      csoloader_unload(&zygisk_modules[i].lib);

      rezygiskd_remove_module(i);

      continue;
    }

    zygisk_modules[i].api.register_module = rezygisk_module_register;
    zygisk_modules[i].api.impl = ENCODE_ID((void *)i);
    zygisk_modules[i].zygisk_module_entry = (void (*)(void *, void *))entry;

    LOGD("Loaded module [%s]. Entry: %p", lib_path, entry);

    zygisk_modules[i].unload = false;
  }

  free_modules(&ms);

  return true;
}

void rz_run_modules_pre(struct zygisk_context *ctx) {
  for (size_t i = 0; i < zygisk_module_length; i++) {
    struct rezygisk_module *m = &zygisk_modules[i];

    /* INFO: A tombstoned slot is zeroed and carries no entry point. */
    if (m->zygisk_module_entry == NULL) continue;

    rz_module_call_on_load(m, ctx->env);

    if (FLAG_GET(ctx, APP_SPECIALIZE)) rz_module_call_pre_app_specialize(m, ctx->args.app);
    else if (FLAG_GET(ctx, SERVER_FORK_AND_SPECIALIZE)) rz_module_call_pre_server_specialize(m, ctx->args.server);
  }
}

void rz_run_modules_post(struct zygisk_context *ctx) {
  FLAG_SET(ctx, POST_SPECIALIZE);
  has_abandoned_modules = false;

  size_t modules_unloaded = 0;
  for (size_t i = 0; i < zygisk_module_length; i++) {
    struct rezygisk_module *m = &zygisk_modules[i];

    if (m->zygisk_module_entry == NULL) continue;

    if (FLAG_GET(ctx, APP_SPECIALIZE)) rz_module_call_post_app_specialize(m, ctx->args.app);
    else if (FLAG_GET(ctx, SERVER_FORK_AND_SPECIALIZE)) rz_module_call_post_server_specialize(m, ctx->args.server);

    if (!m->unload) {
      LOGD("Abandoning module library at %p", &m->lib);

      csoloader_abandon(&m->lib);
      has_abandoned_modules = true;

      continue;
    }

    if (!csoloader_unload(&m->lib)) {
      LOGE("Failed to unload module library");
      has_abandoned_modules = true;

      continue;
    }

    modules_unloaded++;
  }

  if (zygisk_module_length > 0)
    LOGD("Modules unloaded: %zu/%zu", modules_unloaded, zygisk_module_length);
}
