#ifndef HOOK_INTERNAL_H
#define HOOK_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <pthread.h>
#include <regex.h>

#include <plti.h>

#include "module.h"

/* Flag bit indices for zygisk_context.flags */
enum {
  POST_SPECIALIZE,
  APP_FORK_AND_SPECIALIZE,
  APP_SPECIALIZE,
  SERVER_FORK_AND_SPECIALIZE,
  DO_REVERT_UNMOUNT,
  SKIP_FD_SANITIZATION,
  SPECIALIZE_IN_PLACE
};

#define MAX_FD_SIZE 1024
#define MAX_REGISTER_INFO 64
#define MAX_IGNORE_INFO 64
#define MAX_EXEMPTED_FDS 128

struct register_info {
  regex_t regex;
  char *symbol;
  void *callback;
  void **backup;
};

struct ignore_info {
  regex_t regex;
  char *symbol;
};

struct zygisk_context {
  JNIEnv *env;
  union {
    void *ptr;
    struct app_specialize_args_v5 *app;
    struct server_specialize_args_v1 *server;
  } args;

  const char *process;

  int pid;
  uint32_t flags;
  uint32_t info_flags;
  uint8_t allowed_fds[MAX_FD_SIZE];
  int exempted_fds[MAX_EXEMPTED_FDS];
  size_t exempted_fds_count;

  pthread_mutex_t hook_info_lock;
  struct register_info register_info[MAX_REGISTER_INFO];
  size_t register_info_count;
  struct ignore_info ignore_info[MAX_IGNORE_INFO];
  size_t ignore_info_count;
};

#define FLAG_SET(ctx, f) ((ctx)->flags |= (1u << (f)))
#define FLAG_GET(ctx, f) (((ctx)->flags & (1u << (f))) != 0)

static inline bool is_zygote_child(struct zygisk_context *ctx) {
  return ctx->pid == 0 || FLAG_GET(ctx, SPECIALIZE_IN_PLACE);
}

/* Shared injector state */
extern struct zygisk_context *g_ctx;
extern struct plti plti_ctx;
extern bool can_hook_jni;
extern bool has_abandoned_modules;

/* Specialize pipeline entrypoints (hook.c, invoked from jni_hooks.h) */
void rz_init(struct zygisk_context *ctx, JNIEnv *env, void *args);
void rz_cleanup(struct zygisk_context *ctx);
void rz_nativeForkAndSpecialize_pre(struct zygisk_context *ctx);
void rz_nativeForkAndSpecialize_post(struct zygisk_context *ctx);
void rz_nativeSpecializeAppProcess_pre(struct zygisk_context *ctx);
void rz_nativeSpecializeAppProcess_post(struct zygisk_context *ctx);
void rz_nativeForkSystemServer_pre(struct zygisk_context *ctx);
void rz_nativeForkSystemServer_post(struct zygisk_context *ctx);

/* JNI hooking subsystem (jni_hook.c) */
void initialize_jni_hook(void);
void hook_jni_methods(JNIEnv *env, const char *clz, JNINativeMethod *methods, int numMethods);
void unhook_jni_methods(JNIEnv *env);

/* Module loading & Zygisk API subsystem (module_api.c) */
bool load_modules_only(void);
void rz_run_modules_pre(struct zygisk_context *ctx);
void rz_run_modules_post(struct zygisk_context *ctx);
void clear_hook_info(struct zygisk_context *ctx);
void free_plt_hook_list(void);
void plt_hook_forget_maps(void);
void reset_module_table_in_child(void);
void release_module_table(void);

#endif /* HOOK_INTERNAL_H */
