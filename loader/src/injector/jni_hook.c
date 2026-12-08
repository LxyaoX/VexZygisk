#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <dlfcn.h>

#include "logging.h"
#include "misc.h"
#include "art_method.h"
#include "registers.h"
#include "hook_internal.h"

struct jni_hook_entry {
  char *class_name;
  JNINativeMethod *methods;
  size_t methods_count;
};

bool can_hook_jni = false;

static struct jni_hook_entry *jni_hook_list = NULL;
static size_t jni_hook_list_count = 0;
static size_t jni_hook_list_cap = 0;

static void jni_hook_list_add(const char *class_name, JNINativeMethod *methods, size_t count) {
  if (count == 0) return;

  if (jni_hook_list_count == jni_hook_list_cap) {
    size_t next_cap = jni_hook_list_cap == 0 ? 4 : jni_hook_list_cap * 2;
    if (next_cap > SIZE_MAX / sizeof(struct jni_hook_entry)) return;

    struct jni_hook_entry *grown = realloc(jni_hook_list, next_cap * sizeof(struct jni_hook_entry));
    if (!grown) {
      LOGE("Failed to reallocate buffer for JNI hook list");

      return;
    }

    jni_hook_list = grown;
    jni_hook_list_cap = next_cap;
  }

  char *name_copy = strdup(class_name);
  if (!name_copy) {
    LOGE("Failed to allocate memory for class_name");

    return;
  }

  JNINativeMethod *methods_copy = malloc(count * sizeof(JNINativeMethod));
  if (!methods_copy) {
    LOGE("Failed to allocate memory for JNI methods");
    free(name_copy);

    return;
  }

  memcpy(methods_copy, methods, count * sizeof(JNINativeMethod));

  jni_hook_list[jni_hook_list_count].class_name = name_copy;
  jni_hook_list[jni_hook_list_count].methods = methods_copy;
  jni_hook_list[jni_hook_list_count].methods_count = count;
  jni_hook_list_count++;
}

void unhook_jni_methods(JNIEnv *env) {
  for (size_t i = 0; i < jni_hook_list_count; i++) {
    struct jni_hook_entry *entry = &jni_hook_list[i];
    jclass jc = (*env)->FindClass(env, entry->class_name);
    if (jc == NULL) {
      (*env)->ExceptionClear(env);

      LOGE("Failed to find class [%s] to restore its JNI hooks", entry->class_name);
    } else {
      if (entry->methods_count > 0 && (*env)->RegisterNatives(env, jc, entry->methods, (jint)entry->methods_count) != 0) {
        LOGE("Failed to restore JNI hook of class [%s]", entry->class_name);

        (*env)->ExceptionClear(env);
      }

      (*env)->DeleteLocalRef(env, jc);
    }

    free(entry->class_name);
    free(entry->methods);
  }

  free(jni_hook_list);
  jni_hook_list = NULL;
  jni_hook_list_count = 0;
  jni_hook_list_cap = 0;
}

static jint MODIFIER_NATIVE = 0;
static jmethodID member_getModifiers = NULL;

void hook_jni_methods(JNIEnv *env, const char *clz, JNINativeMethod *methods, int numMethods) {
  if (!can_hook_jni) return;

  jclass clazz = (*env)->FindClass(env, clz);
  if (!clazz) {
    (*env)->ExceptionClear(env);

    memset(methods, 0, numMethods * sizeof(JNINativeMethod));

    return;
  }

  JNINativeMethod hooks[32];
  size_t hooks_count = 0;
  bool overflow_logged = false;

  for (int i = 0; i < numMethods; i++) {
    bool is_static = false;

    JNINativeMethod *nm = &methods[i];
    jmethodID mid = (*env)->GetMethodID(env, clazz, nm->name, nm->signature);
    if (!mid) {
      (*env)->ExceptionClear(env);
      mid = (*env)->GetStaticMethodID(env, clazz, nm->name, nm->signature);
      is_static = true;
    }

    if (!mid) {
      (*env)->ExceptionClear(env);
      nm->fnPtr = NULL;

      continue;
    }

    jobject method = (*env)->ToReflectedMethod(env, clazz, mid, is_static);

    /* INFO: Checked before it is used as a receiver: an allocation failure in
              the reflected-method path answers NULL, and CallIntMethod on NULL
              is what turns that into a crash in the zygote. */
    if (method == NULL) {
      (*env)->ExceptionClear(env);
      nm->fnPtr = NULL;

      continue;
    }

    jint modifier = (*env)->CallIntMethod(env, method, member_getModifiers);
    if ((*env)->ExceptionCheck(env) || (modifier & MODIFIER_NATIVE) == 0) {
      (*env)->ExceptionClear(env);
      nm->fnPtr = NULL;

      (*env)->DeleteLocalRef(env, method);

      continue;
    }

    if (hooks_count >= (sizeof(hooks) / sizeof(hooks[0]))) {
      if (!overflow_logged) {
        overflow_logged = true;
        LOGE("more than %zu native methods for %s: the ones past the limit are not hooked",
             sizeof(hooks) / sizeof(hooks[0]), clz);
      }

      nm->fnPtr = NULL;
      (*env)->DeleteLocalRef(env, method);

      continue;
    }

    void *art_method = amethod_from_reflected_method(env, method);
    hooks[hooks_count++] = *nm;

    void *orig = amethod_get_data((uintptr_t)art_method);
    nm->fnPtr = orig;

    LOGV("replaced %s %s orig %p: %s", clz, nm->name, orig, nm->signature);

    (*env)->DeleteLocalRef(env, method);
  }

  if (hooks_count == 0) {
    (*env)->DeleteLocalRef(env, clazz);

    return;
  }

  /* INFO: Checked, because a registration that did not take leaves the module's
            JNI hooks silently absent - the hook list is built here, applied
            here, and nothing later revisits it. */
  if ((*env)->RegisterNatives(env, clazz, hooks, (jint)hooks_count) != JNI_OK) {
    (*env)->ExceptionClear(env);

    LOGE("failed to register the JNI hooks for %s", clz);
  }

  (*env)->DeleteLocalRef(env, clazz);
}

/* INFO: JNI method hook definitions */
#include "jni_hooks.h"

typedef jint (*get_created_java_vms_fn)(JavaVM **, jsize, jsize *);

static bool find_nativehelper_visitor(const struct map_entry *map, void *userdata) {
  if (map->path == NULL || !strstr(map->path, "/libnativehelper.so")) return true;

  /* RTLD_NOLOAD returns the existing handle without changing refcount. */
  void *handle = dlopen(map->path, RTLD_LAZY | RTLD_NOLOAD);
  if (!handle) {
    LOGE("Failed to dlopen %s: %s", map->path, dlerror());

    return false;
  }

  get_created_java_vms_fn *out = (get_created_java_vms_fn *)userdata;
  *out = (get_created_java_vms_fn)dlsym(handle, "JNI_GetCreatedJavaVMs");

  return false;
}

void initialize_jni_hook(void) {
  get_created_java_vms_fn get_created_java_vms =
      (get_created_java_vms_fn)dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs");
  if (!get_created_java_vms) {
    if (!scan_maps_safe("self", find_nativehelper_visitor, &get_created_java_vms)) {
      LOGE("Failed to scan maps for libnativehelper.so");

      return;
    }

    if (!get_created_java_vms) {
      LOGE("Failed to find JNI_GetCreatedJavaVMs");

      return;
    }
  }

  JavaVM *vm = NULL;
  jsize num = 0;
  jint res = get_created_java_vms(&vm, 1, &num);
  if (res != JNI_OK || !vm) return;

  JNIEnv *env = NULL;
  res = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
  if (res != JNI_OK || !env) return;

  /* INFO: Every lookup below clears its own failure: this returns into the
            strdup hook and from there into ART runtime code, and a pending
            exception would abort the zygote on the next JNI call it makes. */
  jclass classMember = (*env)->FindClass(env, "java/lang/reflect/Member");
  if (classMember) {
    member_getModifiers = (*env)->GetMethodID(env, classMember, "getModifiers", "()I");
    if (!member_getModifiers) (*env)->ExceptionClear(env);
  } else {
    (*env)->ExceptionClear(env);
  }

  jclass classModifier = (*env)->FindClass(env, "java/lang/reflect/Modifier");
  if (classModifier) {
    jfieldID fieldId = (*env)->GetStaticFieldID(env, classModifier, "NATIVE", "I");
    if (fieldId) MODIFIER_NATIVE = (*env)->GetStaticIntField(env, classModifier, fieldId);
    else (*env)->ExceptionClear(env);
  } else {
    (*env)->ExceptionClear(env);
  }

  (*env)->DeleteLocalRef(env, classMember);
  (*env)->DeleteLocalRef(env, classModifier);

  if (!member_getModifiers || MODIFIER_NATIVE == 0) return;

  if (!amethod_init(env)) {
    LOGE("failed to init amethod");

    return;
  }

  can_hook_jni = true;
  do_hook_zygote(env);

  /* INFO: ART leaks through libc strings from VexZygisk. We immediately
             clear them here. */
  registers_clear();
}
