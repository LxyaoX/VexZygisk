#ifndef ART_METHOD_H
#define ART_METHOD_H

/* Single translation unit constraint: the file-scope statics below must have
   exactly one instance, so only hook.c includes this header. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <jni.h>

#include "logging.h"

static jfieldID art_method_field = NULL;
static size_t data_offset = 0;

static inline void *amethod_from_reflected_method(JNIEnv *env, jobject method);

/* Inline so the multiple definitions every includer gets are legal (ODR), the
   same rule module.h follows. */

static inline bool amethod_init(JNIEnv *env) {
  jclass clazz = (*env)->FindClass(env, "java/lang/reflect/Executable");
  if (!clazz) {
    LOGW("Executable not found, falling back to FromReflectedMethod");

    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);

    art_method_field = NULL;
  } else {
    art_method_field = (*env)->GetFieldID(env, clazz, "artMethod", "J");
    if (!art_method_field) {
      LOGW("Failed to find artMethod field, falling back to FromReflectedMethod");

      if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    }
  }

  jclass throwable = (*env)->FindClass(env, "java/lang/Throwable");
  if (!throwable) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    LOGE("Failed to find Throwable");

    if (clazz) (*env)->DeleteLocalRef(env, clazz);

    return false;
  }

  jclass clz = (*env)->FindClass(env, "java/lang/Class");
  if (!clz) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    LOGE("Failed to find Class");

    if (clazz) (*env)->DeleteLocalRef(env, clazz);
    (*env)->DeleteLocalRef(env, throwable);

    return false;
  }

  jmethodID get_declared_constructors = (*env)->GetMethodID(env, clz, "getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;");
  (*env)->DeleteLocalRef(env, clz);

  if (get_declared_constructors == NULL) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    LOGE("Failed to find Class.getDeclaredConstructors");

    if (clazz) (*env)->DeleteLocalRef(env, clazz);
    (*env)->DeleteLocalRef(env, throwable);

    return false;
  }

  jobjectArray constructors = (jobjectArray)(*env)->CallObjectMethod(env, throwable, get_declared_constructors);
  (*env)->DeleteLocalRef(env, throwable);
  if ((*env)->ExceptionCheck(env) || !constructors || (*env)->GetArrayLength(env, constructors) < 2) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    LOGE("Throwable has less than 2 constructors");

    if (clazz) (*env)->DeleteLocalRef(env, clazz);
    if (constructors) (*env)->DeleteLocalRef(env, constructors);

    return false;
  }

  jobject first_ctor = (*env)->GetObjectArrayElement(env, constructors, 0);
  jobject second_ctor = (*env)->GetObjectArrayElement(env, constructors, 1);
  if ((*env)->ExceptionCheck(env) || !first_ctor || !second_ctor) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (first_ctor) (*env)->DeleteLocalRef(env, first_ctor);
    if (second_ctor) (*env)->DeleteLocalRef(env, second_ctor);
    (*env)->DeleteLocalRef(env, constructors);
    if (clazz) (*env)->DeleteLocalRef(env, clazz);

    return false;
  }

  uintptr_t first = (uintptr_t)amethod_from_reflected_method(env, first_ctor);
  uintptr_t second = (uintptr_t)amethod_from_reflected_method(env, second_ctor);

  (*env)->DeleteLocalRef(env, first_ctor);
  (*env)->DeleteLocalRef(env, second_ctor);
  (*env)->DeleteLocalRef(env, constructors);
  if (clazz) (*env)->DeleteLocalRef(env, clazz);

  size_t art_method_size = second > first ? second - first : first - second;
  LOGD("ArtMethod size: %zu", art_method_size);

  /* INFO: The two subtractions below have to stay inside the object, so two
            pointers have to fit in the stride the two constructors are apart.
            A smaller value means they were not laid out the way this probe
            assumes, and the difference would underflow size_t into a wild
            offset instead of failing here. */
  if (art_method_size < 2 * sizeof(void *) || (4 * 9 + 3 * sizeof(void *)) < art_method_size) {
    LOGE("ArtMethod size %zu is outside the range this build assumes. There may be something wrong.", art_method_size);

    return false;
  }

  size_t entry_point_offset = art_method_size - sizeof(void *);
  data_offset = entry_point_offset - sizeof(void *);
  LOGD("ArtMethod entrypoint offset: %zu", entry_point_offset);
  LOGD("ArtMethod data offset: %zu", data_offset);

  return true;
}

static inline void *amethod_get_data(uintptr_t self) {
  return *(void **)(self + data_offset);
}

static inline void *amethod_from_reflected_method(JNIEnv *env, jobject method) {
  if (art_method_field) {
    return (void *)(*env)->GetLongField(env, method, art_method_field);
  } else {
    return (void *)(*env)->FromReflectedMethod(env, method);
  }
}

#endif /* ART_METHOD_H */
