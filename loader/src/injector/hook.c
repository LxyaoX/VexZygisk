#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <dlfcn.h>
#include <errno.h>
#include <semaphore.h>

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <sched.h>
#include <unistd.h>

#include <csoloader.h>
#include <plti.h>

#include "daemon.h"
#include "misc.h"
#include "cpp_strings.h"
#include "hiding.h"
#include "unmount.h"
#include "zygisk_paths.h"
#include "zygote_targets.h"
#include "hook_internal.h"

void *start_addr = NULL;
size_t block_size = 0;
bool zygote_injected_reported = false;

struct zygisk_context *g_ctx = NULL;
struct plti plti_ctx;

static void rz_fork_pre(struct zygisk_context *ctx);
static void rz_fork_post(struct zygisk_context *ctx);
static void rz_app_specialize_pre(struct zygisk_context *ctx);
static void rz_app_specialize_post(struct zygisk_context *ctx);

/* Serialize the specialize pipeline across threads; semaphore avoids mutex ownership across fork. */
static sem_t spawn_pipeline_sem;
static pthread_once_t spawn_pipeline_once = PTHREAD_ONCE_INIT;

static void spawn_pipeline_sem_init(void) {
  sem_init(&spawn_pipeline_sem, 0, 1);
}

static void spawn_pipeline_enter(void) {
  pthread_once(&spawn_pipeline_once, spawn_pipeline_sem_init);

  while (sem_wait(&spawn_pipeline_sem) == -1 && errno == EINTR) {
  }
}

static void spawn_pipeline_leave(void) {
  sem_post(&spawn_pipeline_sem);
}

static bool hooks_removed = false;
static bool enable_unloader = false;

static bool update_mnt_ns(enum mount_namespace_state mns_state, bool dry_run) {
  char ns_path[PATH_MAX];
  if (!rezygiskd_update_mns(mns_state, ns_path, sizeof(ns_path))) {
    PLOGE("Failed to update mount namespace");

    return false;
  }

  if (dry_run) return true;

  int updated_ns = open(ns_path, O_RDONLY | O_CLOEXEC);
  if (updated_ns == -1) {
    PLOGE("Failed to open mount namespace [%s]", ns_path);

    return false;
  }

  LOGD("set mount namespace to [%s] fd=[%d]", ns_path, updated_ns);

  if (setns(updated_ns, CLONE_NEWNS) == -1) {
    PLOGE("Failed to set mount namespace [%s]", ns_path);

    close(updated_ns);

    return false;
  }

  close(updated_ns);

  return true;
}

/* INFO: Hook function declarations */
#define DCL_HOOK_FUNC(ret, func, ...) \
  ret (*old_##func)(__VA_ARGS__);     \
  ret new_##func(__VA_ARGS__)

/* INFO: VexZygisk already performs a fork in rz_fork_pre, because of that,
           we avoid duplicate fork in nativeForkAndSpecialize and nativeForkSystemServer
           by caching the pid in fork_pre function and only returning the cached
           pid while it is non-negative, i.e. also for the forked child itself.
           A negative pid means the cached fork failed and the caller has to fork. */
DCL_HOOK_FUNC(int, fork) {
  if (g_ctx && g_ctx->pid >= 0) return g_ctx->pid;

  int pid = old_fork();

  /* INFO: rz_fork_pre's own fork failed, so this one decides the process.
             Recording its result keeps is_zygote_child() truthful: the child
             born here would otherwise be left on the parked -1 and never
             specialise, and a second failure would leave a value that reads as
             "no fork happened" and hands the zygote to the child path. */
  if (g_ctx) g_ctx->pid = pid;

  return pid;
}

/* INFO: file_path is a std::string in the actual class. We represent it as opaque bytes. */
#define STD_STRING_SIZE 24

struct FileDescriptorInfo {
  const int fd;
  const struct stat stat;
  /* INFO: std::string, actually */
  char file_path_storage[STD_STRING_SIZE];
  const int open_flags;
  const int fd_flags;
  const int fs_flags;
  const off_t offset;
  const bool is_sock;
};

/* Avoid aborting Zygote when an unmounted overlay fd can no longer be reopened. */
DCL_HOOK_FUNC(void, _ZNK18FileDescriptorInfo14ReopenOrDetach, void *_this, void *fail_fn) {
  const int fd = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, fd));
  const void *file_path_std_string = (const void *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, file_path_storage));
  const char *file_path = read_std_string(file_path_std_string);
  const bool is_sock = *(const bool *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, is_sock));

  /* INFO: read_std_string() may return NULL for a moved-from or otherwise
           malformed std::string; dereferencing it below would crash the fd
           sanitization hook on every fork. Treat a missing path as "cannot
           verify, leave the fd alone" and defer to the original. */
  if (file_path == NULL)
    goto bypass_fd_check;

  if (is_sock)
    goto bypass_fd_check;

  if (strncmp(file_path, "/memfd:/boot-image-methods.art", strlen("/memfd:/boot-image-methods.art")) == 0)
    goto bypass_fd_check;

  if (access(file_path, F_OK) == -1) {
    LOGD("Failed to open file %s, detaching it", file_path);

    close(fd);

    return;
  }

  bypass_fd_check:
    old__ZNK18FileDescriptorInfo14ReopenOrDetach(_this, fail_fn);
}

/* Android 18 split ReopenOrDetach into ReopenFile (skips O_PATH) and DetachSocket. */
DCL_HOOK_FUNC(void, _ZNK18FileDescriptorInfo10ReopenFile, void *_this, void *fail_fn) {
  const int fd = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, fd));
  const void *file_path_std_string = (const void *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, file_path_storage));
  const char *file_path = read_std_string(file_path_std_string);
  const int open_flags = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, open_flags));

  if (file_path == NULL || (open_flags & O_PATH))
    goto bypass_fd_check;

  if (strncmp(file_path, "/memfd:/boot-image-methods.art", strlen("/memfd:/boot-image-methods.art")) == 0)
    goto bypass_fd_check;

  if (access(file_path, F_OK) == -1) {
    LOGD("Failed to open file %s, detaching it", file_path);

    close(fd);

    return;
  }

  bypass_fd_check:
    old__ZNK18FileDescriptorInfo10ReopenFile(_this, fail_fn);
}

static void unhook_functions(void);
/* Run teardown on the first main-thread pthread_attr_setstacksize before app code executes. */
DCL_HOOK_FUNC(int, pthread_attr_setstacksize, void *target, size_t size) {
  int res = old_pthread_attr_setstacksize((pthread_attr_t *)target, size);
  LOGV("Call pthread_attr_setstacksize in [tid, pid]: %d, %d", gettid(), getpid());

  if (!enable_unloader) return res;

  if (gettid() != getpid()) return res;

  enable_unloader = false;

  if (hooks_removed) {
    unhook_functions();

    csoloader_deinit();

    if (!hooks_removed) {
      LOGW("A hook could not be removed, keeping library hidden");

      if (!module_maps_hidden()) hide_module_maps();

      enable_unloader = false;

      release_module_table();

      return res;
    }

    /* INFO: Modules might use libzygisk.so after postAppSpecialize. We can only
               free it when we are really before hiding it. */
    release_module_table();

    if (start_addr != NULL && block_size > 0 && res == 0) {
      LOGD("unmap libzygisk.so loaded at %p with size %zu", start_addr, block_size);

      [[clang::musttail]] return munmap(start_addr, block_size);
    }
  }

  return res;
}

DCL_HOOK_FUNC(char *, strdup, const char *str) {
  /* INFO: The comparison runs on every strdup the process makes, and there is
            only ever the one string it looks for. Once the hook is installed
            the answer cannot change, so the search is skipped - and the retry
            this exists for still happens, because the flag is set only by a
            setup that got all the way through. */
  if (!can_hook_jni && str != NULL && strcmp(str, "com.android.internal.os.ZygoteInit") == 0) {
    LOGV("strdup %s", str);

    initialize_jni_hook();
  }

  return old_strdup(str);
}

static void hook_unloader(void);
/* Hook trigger fired via property_get once libart.so is loaded and before ART starts. */
DCL_HOOK_FUNC(int, property_get, const char *key, char *value, const char *default_value) {
  hook_unloader();

  return old_property_get(key, value, default_value);
}

#undef DCL_HOOK_FUNC


/* INFO: Signal mask helper */
static int sigmask(int how, int signum) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, signum);

  return sigprocmask(how, &set, NULL);
}

static void rz_fork_pre(struct zygisk_context *ctx) {
  /* INFO: Do our own fork before loading any 3rd party code.
              First block SIGCHLD, unblock after original fork is done.
  */
  sigmask(SIG_BLOCK, SIGCHLD);
  ctx->pid = old_fork();
  if (ctx->pid != 0 || FLAG_GET(ctx, SKIP_FD_SANITIZATION)) return;

  /* INFO: Record all open fds */
  DIR *dir = opendir("/proc/self/fd");
  if (!dir) {
    PLOGE("Failed to open /proc/self/fd");

    return;
  }

  struct dirent *entry;
  while ((entry = readdir(dir))) {
    int fd = parse_int(entry->d_name);
    if (fd < 0) continue;

    if (fd >= MAX_FD_SIZE) {
      close(fd);

      continue;
    }

    ctx->allowed_fds[fd] = 1;
  }

  /* INFO: The dirfd should not be allowed */
  int dfd = dirfd(dir);
  if (dfd >= 0 && dfd < MAX_FD_SIZE) ctx->allowed_fds[dfd] = 0;

  closedir(dir);
}

/* INFO: Marks every fd in `fdsArray` as allowed and hands back how many
         entries it held, so the caller that has to append to the array does not
         ask for the length a second time. Zero when there is no array. */
static jint mark_fds_allowed(struct zygisk_context *ctx, JNIEnv *env, jintArray fdsArray) {
  if (!fdsArray) return 0;

  /* INFO: An allocation failure in GetIntArrayElements answers NULL with an OOM
            exception pending, and while one is pending the only JNI calls allowed
            are ExceptionOccurred/ExceptionClear - calling GetArrayLength in that
            state is a JNI violation that CheckJNI aborts on. Take the length
            first: the caller appending to the array needs it whether or not the
            contents could be pinned, and asking for it twice bought nothing. */
  jint len = (*env)->GetArrayLength(env, fdsArray);

  jint *arr = (*env)->GetIntArrayElements(env, fdsArray, NULL);

  if (arr == NULL) {
    (*env)->ExceptionClear(env);

    return len;
  }

  for (jint i = 0; i < len; ++i) {
    int fd = arr[i];
    if (fd >= 0 && fd < MAX_FD_SIZE) ctx->allowed_fds[fd] = 1;
  }

  (*env)->ReleaseIntArrayElements(env, fdsArray, arr, JNI_ABORT);

  return len;
}

static void rz_sanitize_fds(struct zygisk_context *ctx) {
  if (FLAG_GET(ctx, SKIP_FD_SANITIZATION)) return;

  if (FLAG_GET(ctx, APP_FORK_AND_SPECIALIZE)) {
    jintArray fdsToIgnore = ctx->args.app->fds_to_ignore ? *ctx->args.app->fds_to_ignore : NULL;
    jint len = mark_fds_allowed(ctx, ctx->env, fdsToIgnore);

    if (ctx->exempted_fds_count > 0) {
      /* INFO: What is ours to keep is decided here, whatever happens to the
                framework's array below: the fds were exempted by a module,
                and our own close-walk must not take them even when the array
                they were meant to ride could not be built. */
      for (size_t i = 0; i < ctx->exempted_fds_count; i++) {
        int fd = ctx->exempted_fds[i];
        if (fd >= 0 && fd < MAX_FD_SIZE) ctx->allowed_fds[fd] = 1;
      }

      FLAG_SET(ctx, SKIP_FD_SANITIZATION);

      jintArray newArray = (*ctx->env)->NewIntArray(ctx->env, (jsize)(len + ctx->exempted_fds_count));
      if (newArray) {
        /* INFO: The original entries only stop being the answer once the
                  whole copy is known good: a failed read of the old array
                  would leave the zero-filled new one installed, and the
                  framework's sanitizer would then close fds it was told to
                  keep. */
        bool copied = true;

        if (fdsToIgnore && len > 0) {
          jint *arr = (*ctx->env)->GetIntArrayElements(ctx->env, fdsToIgnore, NULL);

          /* INFO: Same failure as above. The copied region is skipped rather
                    than read through a NULL, which would take the fork down
                    while it is only trying to exempt some fds. */
          if (arr != NULL) {
            (*ctx->env)->SetIntArrayRegion(ctx->env, newArray, 0, len, arr);
            (*ctx->env)->ReleaseIntArrayElements(ctx->env, fdsToIgnore, arr, JNI_ABORT);
          } else {
            (*ctx->env)->ExceptionClear(ctx->env);

            copied = false;
          }
        }

        (*ctx->env)->SetIntArrayRegion(ctx->env, newArray, len, (jsize)ctx->exempted_fds_count, ctx->exempted_fds);

        /* INFO: The pre-O argument variants have no fds_to_ignore to
                  replace - the pointer is NULL there - and writing through
                  it is a crash in the middle of specialize. The flags and
                  the allowed set above are the whole exemption on those
                  builds. */
        if (copied && ctx->args.app->fds_to_ignore != NULL) {
          *ctx->args.app->fds_to_ignore = newArray;

          (*ctx->env)->DeleteLocalRef(ctx->env, fdsToIgnore);
        } else if (!copied) {
          (*ctx->env)->DeleteLocalRef(ctx->env, newArray);

          LOGW("the framework's fd ignore list is kept: its copy could not be read");
        }
      } else {
        (*ctx->env)->ExceptionClear(ctx->env);

        LOGW("the exempted fds are only marked for our own walk: no array could be built for the framework's");
      }
    }
  }

  if (ctx->pid != 0) return;

  /* INFO: Close all forbidden fds to prevent crashing */
  DIR *dir = opendir("/proc/self/fd");
  if (!dir) {
    PLOGE("Failed to open /proc/self/fd");

    return;
  }

  int dfd = dirfd(dir);
  struct dirent *entry;
  while ((entry = readdir(dir))) {
    int fd = parse_int(entry->d_name);
    if (fd < 0 || fd >= MAX_FD_SIZE || fd == dfd || ctx->allowed_fds[fd]) continue;

    close(fd);

    LOGW("Closed leaked fd: %d", fd);
  }

  closedir(dir);
}

static void rz_fork_post(struct zygisk_context *ctx) {
  sigmask(SIG_UNBLOCK, SIGCHLD);

  /* INFO: Nothing of the parent's to give back. The process name is taken after
            the fork now, so only the child ever holds one and it hands it back
            in post-specialize; the release that used to stand here existed for
            an allocation the parent no longer makes. */
  (void) ctx;

  g_ctx = NULL;
}


/* Resolve the owning app UID from app_data_dir for isolated processes so denylist matching works. */
static bool resolve_app_uid(struct zygisk_context *ctx, uid_t *out_uid) {
  uid_t uid = *ctx->args.app->uid;

  if (IS_ISOLATED_SERVICE(uid) && ctx->args.app->app_data_dir) {
    /* INFO: If the app is an isolated service, we use the UID of the
               app's process data directory, which is the UID of the
               app itself, which root implementations actually use.
    */
    const char *data_dir = (*ctx->env)->GetStringUTFChars(ctx->env, *ctx->args.app->app_data_dir, NULL);
    if (!data_dir) {
      /* INFO: The same OOM bail-out the specialize path takes: GetStringUTFChars
                leaves an exception pending, which would abort the next JNI call
                in the specialize path if it were carried past this return. */
      (*ctx->env)->ExceptionClear(ctx->env);
      LOGE("Failed to get app data directory");

      return false;
    }

    struct stat st;
    if (stat(data_dir, &st) == -1) {
      PLOGE("Failed to stat app data directory [%s]", data_dir);

      (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->app_data_dir, data_dir);

      return false;
    }

    uid = st.st_uid;
    LOGD("Isolated service being related to UID %d, app data dir: %s", uid, data_dir);

    (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->app_data_dir, data_dir);
  }

  *out_uid = uid;

  return true;
}

/* INFO: A/B switch for the clean-namespace experiment. The marker lives
         beside the other daemon-owned files, so removing it and rebooting
         is the whole rollback. Without it this is one failed stat(). */
static bool force_clean_namespace_enabled(void) {
  struct stat st;

  return stat(ZYGISK_TMP_PATH "/force-clean-ns", &st) == 0;
}

/* Capture the clean reference mount namespace from the first spawned process. */
static void capture_clean_namespace(struct zygisk_context *ctx) {
  if ((ctx->info_flags & PROCESS_IS_FIRST_STARTED) != PROCESS_IS_FIRST_STARTED) return;
  if ((ctx->info_flags & PROCESS_ON_DENYLIST) == PROCESS_ON_DENYLIST) return;
  if ((ctx->info_flags & PROCESS_IS_MANAGER) == PROCESS_IS_MANAGER) return;

  update_mnt_ns(Clean, true);
}

/* Isolate mounts for denylisted processes: app zygotes switch to the cached clean namespace,
   while regular apps unshare and revert in-place (falling back to the clean namespace). */
static void isolate_denylisted(struct zygisk_context *ctx, bool is_app_zygote) {
  FLAG_SET(ctx, DO_REVERT_UNMOUNT);

  if (is_app_zygote) {
    if (!update_mnt_ns(Clean, false)) {
      LOGE("Failed to switch the app zygote to the clean mount namespace");
    }

    return;
  }

  if (!revert_mode_enabled() ||
      unshare(CLONE_NEWNS) == -1 ||
      mount(NULL, "/", NULL, MS_SLAVE | MS_REC, NULL) == -1 ||
      !revert_root_traces_here()) {
    update_mnt_ns(Clean, false);
  }
}

static void rz_app_specialize_pre(struct zygisk_context *ctx) {
  FLAG_SET(ctx, APP_SPECIALIZE);

  uid_t uid;
  if (!resolve_app_uid(ctx, &uid)) return;

  ctx->info_flags = rezygiskd_get_process_flags(uid, ctx->process);

  capture_clean_namespace(ctx);

  if (force_clean_namespace_enabled()) {
    const char *process = ctx->process != NULL ? ctx->process : "app";

    LOGD("Clean-namespace experiment: switching %s to the cached clean mount namespace", process);

    if (!update_mnt_ns(Clean, false))
      LOGE("Clean-namespace experiment: failed to switch %s", process);
  }

  if ((ctx->info_flags & PROCESS_IS_MANAGER) == PROCESS_IS_MANAGER) {
    LOGD("Manager process detected. Notifying that Zygisk has been enabled.");

    /* INFO: Tells the root manager that Zygisk is working, so that it can be
               recognized as enabled and Zygisk modules work properly.
    */
    setenv("ZYGISK_ENABLED", "1", 1);
  }

  /* Update mount namespace before preSpecialize so module mount changes are preserved;
     WebView and denylisted app zygotes are also isolated here. */
  bool is_app_zygote = zygote_process_is_app_zygote(ctx->process);
  bool is_webview_zygote = ctx->process != NULL && strcmp(ctx->process, "webview_zygote") == 0;
  bool in_denylist = (ctx->info_flags & PROCESS_ON_DENYLIST) == PROCESS_ON_DENYLIST || is_webview_zygote;

  if (in_denylist) isolate_denylisted(ctx, is_app_zygote);

  /* After setns, so a module can update the mounts of an application without
     setns overwriting what it set up. */
  rz_run_modules_pre(ctx);

  /* A module may ask for denylist unmount even though the process is not on
     the denylist, so apply the same isolation path after preSpecialize. */
  if (!in_denylist && FLAG_GET(ctx, DO_REVERT_UNMOUNT)) isolate_denylisted(ctx, is_app_zygote);
}

static void rz_app_specialize_post(struct zygisk_context *ctx) {
  rz_run_modules_post(ctx);

  /* Scrub bionic's getmntent buffer and hide remaining module mappings when revert is active. */
  if (FLAG_GET(ctx, DO_REVERT_UNMOUNT)) {
    refresh_mount_line();

    if (has_abandoned_modules) hide_module_maps();
  }

  /* INFO: Allow the process name string to be released */
  (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->nice_name, ctx->process);
  g_ctx = NULL;
}

/* INFO: Both pre hooks need the pinned name before they can query the daemon.
            A failed read leaves an OOM exception pending; clearing it here keeps
            the wrapper's following JNI call from aborting under CheckJNI. */
static bool acquire_process_name(struct zygisk_context *ctx) {
  ctx->process = (*ctx->env)->GetStringUTFChars(ctx->env, *ctx->args.app->nice_name, NULL);
  if (ctx->process != NULL) return true;

  (*ctx->env)->ExceptionClear(ctx->env);
  LOGW("Failed to read the process name, this process is specialized without us");

  return false;
}

void rz_nativeSpecializeAppProcess_pre(struct zygisk_context *ctx) {
  if (!acquire_process_name(ctx)) return;

  LOGV("pre specialize [%s]", ctx->process);

  FLAG_SET(ctx, SKIP_FD_SANITIZATION);

  /* INFO: This path specialises the calling process without a fork, so it is
             the caller that is the "child" here. Marking it is what lets
             is_zygote_child() tell that apart from a failed fork, which parks
             the same -1. */
  FLAG_SET(ctx, SPECIALIZE_IN_PLACE);

  rz_app_specialize_pre(ctx);
}

void rz_nativeSpecializeAppProcess_post(struct zygisk_context *ctx) {
  /* INFO: Gated on the name: a pre that bailed out above never ran the
            module callbacks, so the post must not run them either - and the
            release inside would hand ART a NULL it is not required to take. */
  if (ctx->process == NULL) {
    g_ctx = NULL;

    return;
  }

  LOGV("post specialize [%s]", ctx->process);
  rz_app_specialize_post(ctx);
}

void rz_nativeForkSystemServer_pre(struct zygisk_context *ctx) {
  LOGV("pre forkSystemServer");
  FLAG_SET(ctx, SERVER_FORK_AND_SPECIALIZE);

  /* INFO: system_server is left alone on purpose. It is the first child zygote
           forks and nothing hides it, so it keeps the module tree the framework
           expects: KernelSU's meta-module mechanism hangs Zygisk and
           framework-level content off those very mounts. Nothing here has to
           special-case it, because the revert only ever runs on a denylisted
           process, on that process's own copy of the mount tree. */
  rz_fork_pre(ctx);
  if (!is_zygote_child(ctx)) return;

  rz_run_modules_pre(ctx);

  rz_sanitize_fds(ctx);
}

void rz_nativeForkSystemServer_post(struct zygisk_context *ctx) {
  if (ctx->pid == 0) {
    LOGV("post forkSystemServer");

    rz_run_modules_post(ctx);
  }

  rz_fork_post(ctx);
}

void rz_nativeForkAndSpecialize_pre(struct zygisk_context *ctx) {
  FLAG_SET(ctx, APP_FORK_AND_SPECIALIZE);

  /* INFO: Deliberately no revert here. Stripping the mounts out of the zygote
           would strip them out of every later fork too, including the apps
           that are meant to keep them - a metamodule's themes and overlays
           among them. The revert runs per denylisted process from
           rz_app_specialize_pre instead, on that process's own copy of the
           mount tree. */
  rz_fork_pre(ctx);
  if (!is_zygote_child(ctx)) return;

  /* INFO: The name is read here, after the fork, and only here. Both halves
            used to take it - the parent's copy existed only to be handed back
            in rz_fork_post - so the zygote paid one JNI allocation, one pinned
            string and one release per process it spawned, for a value only the
            child ever reads: the daemon query and the webview check are both
            below this line. */
  if (!acquire_process_name(ctx)) return;

  rz_app_specialize_pre(ctx);
  rz_sanitize_fds(ctx);
}

void rz_nativeForkAndSpecialize_post(struct zygisk_context *ctx) {
  /* INFO: Gated on the name and not the pid: a first fork that failed parks
            pid at -1 and the pre returns before the name is read, but the
            framework's own fork then succeeds through the new_fork hook and
            sets pid to 0 - a post that keyed on that alone would run module
            post-callbacks whose pre never ran, and release a NULL name. */
  if (ctx->pid == 0 && ctx->process != NULL) {
    LOGV("post forkAndSpecialize [%s]", ctx->process);
    rz_app_specialize_post(ctx);
  } else if (ctx->pid == 0) {
    g_ctx = NULL;
  }

  rz_fork_post(ctx);
}

void rz_init(struct zygisk_context *ctx, JNIEnv *env, void *args) {
  spawn_pipeline_enter();

  /* Reset only counts and the allowed_fds bitmap to avoid zeroing ~11 KiB of regex_t tables. */
  memset(ctx->allowed_fds, 0, sizeof(ctx->allowed_fds));
  ctx->flags = 0;
  ctx->info_flags = 0;
  ctx->process = NULL;
  ctx->exempted_fds_count = 0;
  ctx->register_info_count = 0;
  ctx->ignore_info_count = 0;

  ctx->env = env;
  ctx->args.ptr = args;
  ctx->pid = -1;
  pthread_mutex_init(&ctx->hook_info_lock, NULL);

  g_ctx = ctx;
}

void rz_cleanup(struct zygisk_context *ctx) {
  g_ctx = NULL;

  /* INFO: The pipeline is over as far as the process-global state is
            concerned; parent and child each release their own copy of the
            semaphore here (the child inherited it mid-pipeline). */
  spawn_pipeline_leave();

  if (!is_zygote_child(ctx)) {
    pthread_mutex_destroy(&ctx->hook_info_lock);

    return;
  }

  hooks_removed = true;

  unhook_jni_methods(ctx->env);

  clear_hook_info(ctx);

  free_plt_hook_list();

  /* INFO: And the table the registrations shared goes with them: nothing will
            ask for a hook again in this process, and holding a table that
            describes a process that has since moved on is how a stale answer
            gets handed to whoever asks next. */
  plt_hook_forget_maps();

  reset_module_table_in_child();

  enable_unloader = true;
  pthread_mutex_destroy(&ctx->hook_info_lock);
}

/* INFO: One PLT hook, added and removed through the macros below. The
         "commit" that actually applies a batch is api_plt_hook_commit (and its
         v4 form) further up; this pair is the per-symbol half. */
static bool hook_register(const char *lib_name, const char *symbol, bool is_prefix, void *new_func, void **backup) {
  if (!(is_prefix ? plti_add_hook_by_prefix : plti_add_hook)(&plti_ctx, lib_name, symbol, new_func, backup)) {
    LOGE("Failed to register plt_hook \"%s\" with PLTI", symbol);

    return false;
  }

  LOGD("Registered plt_hook for symbol \"%s\" in library \"%s\"", symbol, lib_name);

  return true;
}

static bool hook_unregister(const char *lib_name, const char *symbol, bool is_prefix, void **backup) {
  if (!(is_prefix ? plti_remove_hook_by_prefix : plti_remove_hook)(&plti_ctx, lib_name, symbol, backup)) {
    LOGE("Failed to unregister plt_hook \"%s\" with PLTI", symbol);

    hooks_removed = false;

    return false;
  }

  LOGD("Unregistered plt_hook for symbol \"%s\" in library \"%s\"", symbol, lib_name);

  return true;
}

#define PLT_HOOK_REGISTER_SYM(LIB, SYM, NAME, IS_PREFIX)                       \
  hook_register(LIB, SYM, IS_PREFIX, (void *)new_##NAME, (void **)&old_##NAME)

#define PLT_HOOK_REGISTER(LIB, SYM, IS_PREFIX)     \
  PLT_HOOK_REGISTER_SYM(LIB, #SYM, SYM, IS_PREFIX)

#define PLT_HOOK_UNREGISTER_SYM(LIB, SYM, NAME, IS_PREFIX)   \
  hook_unregister(LIB, SYM, IS_PREFIX, (void **)&old_##NAME)

#define PLT_HOOK_UNREGISTER(LIB, SYM, IS_PREFIX)     \
  PLT_HOOK_UNREGISTER_SYM(LIB, #SYM, SYM, IS_PREFIX)

void hook_functions(void) {
  if (!plti_init(&plti_ctx)) {
    LOGE("Failed to initialize PLTI");

    return;
  }

  if (!plti_add_lib(&plti_ctx, "libandroid_runtime.so")) {
    LOGE("Failed to add libandroid_runtime.so to PLTI");

    return;
  }

  /* INFO: Each result is logged rather than checked, because nothing here
            can undo a partial setup: the four are one batch, and the loader
            still has to run with whichever ones took. */
  if (!PLT_HOOK_REGISTER("libandroid_runtime.so", fork, false))
    LOGE("Failed to hook fork in libandroid_runtime.so");
  if (!PLT_HOOK_REGISTER("libandroid_runtime.so", strdup, false))
    LOGE("Failed to hook strdup in libandroid_runtime.so");
  if (!PLT_HOOK_REGISTER("libandroid_runtime.so", property_get, false))
    LOGE("Failed to hook property_get in libandroid_runtime.so");
  if (!PLT_HOOK_REGISTER_SYM("libandroid_runtime.so", "_ZNK18FileDescriptorInfo14ReopenOrDetach", _ZNK18FileDescriptorInfo14ReopenOrDetach, true) &&
      !PLT_HOOK_REGISTER_SYM("libandroid_runtime.so", "_ZNK18FileDescriptorInfo10ReopenFile", _ZNK18FileDescriptorInfo10ReopenFile, true)) {
    LOGE("Failed to hook FileDescriptorInfo::ReopenOrDetach or ReopenFile in libandroid_runtime.so");
  }
}

static void hook_unloader(void) {
  /* Run one-time PLT/module setup with retry until libart and daemon are ready; guard re-entry. */
  static bool installed = false;
  static bool in_progress = false;
  static bool libart_added = false;
  static bool unloader_hooked = false;
  if (installed || in_progress) return;

  in_progress = true;

  if (!libart_added) {
    if (!plti_add_lib(&plti_ctx, "libart.so")) {
      LOGE("Failed to add libart.so to PLTI, retrying on a later property_get");

      in_progress = false;

      return;
    }

    libart_added = true;
  }

  if (!unloader_hooked) {
    if (!PLT_HOOK_REGISTER("libart.so", pthread_attr_setstacksize, false)) {
      LOGE("Failed to hook pthread_attr_setstacksize, retrying on a later property_get");

      in_progress = false;

      return;
    }

    unloader_hooked = true;
  }

  /* INFO: Loaded before the trigger is unhooked, for the same reason: a
            failed load needs a later call to retry on, and this is the only
            trigger there is. */
  if (!load_modules_only()) {
    LOGE("Failed to load modules, retrying on a later property_get");

    in_progress = false;

    return;
  }

  if (!zygote_injected_reported) {
    zygote_injected_reported = rezygiskd_zygote_injected();
  }

  PLT_HOOK_UNREGISTER("libandroid_runtime.so", property_get, false);

  installed = true;
  in_progress = false;

  LOGD("VexZygisk unloader hooked successfully");
}

static void unhook_functions(void) {
  PLT_HOOK_UNREGISTER("libandroid_runtime.so", fork, false);
  PLT_HOOK_UNREGISTER("libandroid_runtime.so", strdup, false);
  if (old__ZNK18FileDescriptorInfo14ReopenOrDetach) {
    PLT_HOOK_UNREGISTER_SYM("libandroid_runtime.so", "_ZNK18FileDescriptorInfo14ReopenOrDetach", _ZNK18FileDescriptorInfo14ReopenOrDetach, true);
  } else if (old__ZNK18FileDescriptorInfo10ReopenFile) {
    PLT_HOOK_UNREGISTER_SYM("libandroid_runtime.so", "_ZNK18FileDescriptorInfo10ReopenFile", _ZNK18FileDescriptorInfo10ReopenFile, true);
  } else {
    LOGE("Failed to unregister FileDescriptorInfo::ReopenOrDetach or ReopenFile");
    hooks_removed = false;
  }
  PLT_HOOK_UNREGISTER("libart.so", pthread_attr_setstacksize, false);
}
