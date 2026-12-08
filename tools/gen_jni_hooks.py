#!/usr/bin/env python3
"""Generate or verify loader/src/injector/jni_hooks.h.

Usage:
  gen_jni_hooks.py           # write loader/src/injector/jni_hooks.h
  gen_jni_hooks.py --check   # exit non-zero if jni_hooks.h is out of date
"""

from __future__ import annotations

import difflib
import sys
from dataclasses import dataclass
from pathlib import Path


class JType:
    def __init__(self, cpp: str, desc: str) -> None:
        self.cpp = cpp
        self.desc = desc


JINT = JType("jint", "I")
JLONG = JType("jlong", "J")
JBOOLEAN = JType("jboolean", "Z")
JSTRING = JType("jstring", "Ljava/lang/String;")
JVOID = JType("void", "V")


def JARRAY(elem: JType) -> JType:
    if elem is JINT:
        return JType("jintArray", "[I")
    if elem is JLONG:
        return JType("jlongArray", "[J")
    if elem is JBOOLEAN:
        return JType("jbooleanArray", "[Z")
    return JType("jobjectArray", "[" + elem.desc)


_anon_counter = 0


@dataclass
class Arg:
    name: str
    jtype: JType
    set_arg: bool = False


def arg(name: str, jtype: JType) -> Arg:
    return Arg(name, jtype, False)


def arg_set(name: str, jtype: JType) -> Arg:
    return Arg(name, jtype, True)


def anon(jtype: JType) -> Arg:
    global _anon_counter
    name = f"_{_anon_counter}"
    _anon_counter += 1
    return Arg(name, jtype, False)


@dataclass
class Ret:
    value: str | None
    jtype: JType


def ret(value: str | None, jtype: JType) -> Ret:
    return Ret(value, jtype)


class Method:
    def __init__(self, version: str, base: str, ret_spec: Ret, args: list[Arg]) -> None:
        self.version = version
        self.base = base
        self.ret = ret_spec
        self.args = args

    @property
    def func_name(self) -> str:
        return f"{self.base}_{self.version}"

    @property
    def descriptor(self) -> str:
        return "(" + "".join(a.jtype.desc for a in self.args) + ")" + self.ret.jtype.desc

    def cpp_args(self) -> str:
        return ", ".join(f"{a.jtype.cpp} {a.name}" for a in self.args)

    def arg_names(self) -> str:
        return ", ".join(a.name for a in self.args)

    def render_def(self) -> str:
        lines: list[str] = []
        lines.append(
            f"__attribute__((no_stack_protector)) static {self.ret.jtype.cpp} "
            f"{self.func_name}(JNIEnv *env, jclass clazz, {self.cpp_args()}) {{"
        )
        if self.base == "nativeForkSystemServer":
            lines.append(
                "  struct server_specialize_args_v1 args = { "
                ".uid = &uid, .gid = &gid, .gids = &gids, .runtime_flags = &runtime_flags, "
                ".permitted_capabilities = &permitted_capabilities, "
                ".effective_capabilities = &effective_capabilities };"
            )
        else:
            lines.append(
                "  struct app_specialize_args_v5 args = { "
                ".uid = &uid, .gid = &gid, .gids = &gids, .runtime_flags = &runtime_flags, "
                ".rlimits = &rlimits, .mount_external = &mount_external, .se_info = &se_info, "
                ".nice_name = &nice_name, .instruction_set = &instruction_set, "
                ".app_data_dir = &app_data_dir };"
            )
        for a in self.args:
            if a.set_arg:
                lines.append(f"  args.{a.name} = &{a.name};")
        lines.append("  struct zygisk_context ctx;")
        lines.append("  rz_init(&ctx, env, &args);")
        lines.append(f"  rz_{self.base}_pre(&ctx);")
        lines.append(f"  (({self.base}_fn){self.base}_orig)(")
        lines.append(f"    env, clazz, {self.arg_names()}")
        lines.append("  );")
        lines.append(f"  rz_{self.base}_post(&ctx);")
        lines.append("  rz_cleanup(&ctx);")
        if self.ret.value is not None:
            lines.append(f"  return {self.ret.value};")
        lines.append("}")
        return "\n".join(lines)


def fas(version: str, args: list[Arg]) -> Method:
    return Method(version, "nativeForkAndSpecialize", ret("ctx.pid", JINT), args)


def spec(version: str, args: list[Arg]) -> Method:
    return Method(version, "nativeSpecializeAppProcess", ret(None, JVOID), args)


def gen_jni_group(methods: list[Method]) -> str:
    base = methods[0].base
    ret_cpp = methods[0].ret.jtype.cpp
    out: list[str] = [
        f"static void *{base}_orig = NULL;",
        f"typedef {ret_cpp} (*{base}_fn)(JNIEnv *, jclass, ...);",
    ]
    for m in methods:
        out.append(m.render_def())
    out.append(f"static JNINativeMethod {base}_methods[] = {{")
    for m in methods:
        out.append("  {")
        out.append(f'    "{base}",')
        out.append(f'    "{m.descriptor}",')
        out.append(f"    (void *) &{m.func_name}")
        out.append("  },")
    out.append("};")
    return "\n".join(out) + "\n"


DO_HOOK_ZYGOTE = '\nstatic void do_hook_zygote(JNIEnv *env) {\n  const char *clz = "com/android/internal/os/Zygote";\n\n  JNINativeMethod hooks[3];\n  int hooks_count = 0;\n\n  int fork_specialize_methods_count = sizeof(nativeForkAndSpecialize_methods) / sizeof(nativeForkAndSpecialize_methods[0]);\n  hook_jni_methods(env, clz, nativeForkAndSpecialize_methods, fork_specialize_methods_count);\n  for (int i = 0; i < fork_specialize_methods_count; i++) {\n    if (!nativeForkAndSpecialize_methods[i].fnPtr) continue;\n\n    nativeForkAndSpecialize_orig = nativeForkAndSpecialize_methods[i].fnPtr;\n    hooks[hooks_count++] = nativeForkAndSpecialize_methods[i];\n\n    break;\n  }\n\n  int specialize_methods_count = sizeof(nativeSpecializeAppProcess_methods) / sizeof(nativeSpecializeAppProcess_methods[0]);\n  hook_jni_methods(env, clz, nativeSpecializeAppProcess_methods, specialize_methods_count);\n  for (int i = 0; i < specialize_methods_count; i++) {\n    if (!nativeSpecializeAppProcess_methods[i].fnPtr) continue;\n\n    nativeSpecializeAppProcess_orig = nativeSpecializeAppProcess_methods[i].fnPtr;\n    hooks[hooks_count++] = nativeSpecializeAppProcess_methods[i];\n\n    break;\n  }\n\n  int server_methods_count = sizeof(nativeForkSystemServer_methods) / sizeof(nativeForkSystemServer_methods[0]);\n  hook_jni_methods(env, clz, nativeForkSystemServer_methods, server_methods_count);\n  for (int i = 0; i < server_methods_count; i++) {\n    if (!nativeForkSystemServer_methods[i].fnPtr) continue;\n\n    nativeForkSystemServer_orig = nativeForkSystemServer_methods[i].fnPtr;\n    hooks[hooks_count++] = nativeForkSystemServer_methods[i];\n\n    break;\n  }\n\n  jni_hook_list_add(clz, hooks, hooks_count);\n}\n\n#endif /* JNI_HOOKS_H */\n'


def generate() -> str:
    global _anon_counter
    _anon_counter = 0

    fork_and_specialize = [
        
        fas(
            "l",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
            ],
        ),
        
        fas(
            "o",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
            ],
        ),
        
        fas(
            "p",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
            ],
        ),
        
        fas(
            "q_alt",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
            ],
        ),
        
        fas(
            "r",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
            ],
        ),
        
        fas(
            "u",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
            ],
        ),
        
        fas(
            "c",
            [
                arg("uid", JINT),
                anon(JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                anon(JBOOLEAN),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
            ],
        ),
        
        fas(
            "samsung_m",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                anon(JINT),
                anon(JINT),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
            ],
        ),
        
        fas(
            "samsung_n",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                anon(JINT),
                anon(JINT),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                anon(JINT),
            ],
        ),
        
        fas(
            "samsung_o",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                anon(JINT),
                anon(JINT),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
            ],
        ),
        
        fas(
            "samsung_p",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                anon(JINT),
                anon(JINT),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
            ],
        ),
        
        fas(
            "samsung_b",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                anon(JBOOLEAN),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
            ],
        ),
        
        fas(
            "grapheneos_u",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
                anon(JARRAY(JLONG)),
            ],
        ),
        
        fas(
            "grapheneos_u_alt",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                anon(JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
                anon(JARRAY(JLONG)),
            ],
        ),
        
        fas(
            "grapheneos_c",
            [
                anon(JARRAY(JLONG)),
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg("fds_to_close", JARRAY(JINT)),
                arg_set("fds_to_ignore", JARRAY(JINT)),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                anon(JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
            ],
        ),
    ]

    specialize = [
        
        spec(
            "q",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
            ],
        ),
        
        spec(
            "q_alt",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
            ],
        ),
        
        spec(
            "r",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
            ],
        ),
        
        spec(
            "u",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
            ],
        ),
        
        spec(
            "c",
            [
                arg("uid", JINT),
                anon(JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
            ],
        ),
        
        spec(
            "samsung_q",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                anon(JINT),
                anon(JINT),
                arg("nice_name", JSTRING),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
            ],
        ),
        
        spec(
            "grapheneos_u",
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
                anon(JARRAY(JLONG)),
            ],
        ),
        
        spec(
            "grapheneos_c",
            [
                anon(JARRAY(JLONG)),
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("mount_external", JINT),
                arg("se_info", JSTRING),
                arg("nice_name", JSTRING),
                arg_set("is_child_zygote", JBOOLEAN),
                arg("instruction_set", JSTRING),
                arg("app_data_dir", JSTRING),
                arg_set("is_top_app", JBOOLEAN),
                arg_set("pkg_data_info_list", JARRAY(JSTRING)),
                arg_set("whitelisted_data_info_list", JARRAY(JSTRING)),
                arg_set("mount_data_dirs", JBOOLEAN),
                arg_set("mount_storage_dirs", JBOOLEAN),
                arg_set("mount_sysprop_overrides", JBOOLEAN),
            ],
        ),
    ]

    server = [
        Method(
            "l",
            "nativeForkSystemServer",
            ret("ctx.pid", JINT),
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("permitted_capabilities", JLONG),
                arg("effective_capabilities", JLONG),
            ],
        ),
        Method(
            "samsung_q",
            "nativeForkSystemServer",
            ret("ctx.pid", JINT),
            [
                arg("uid", JINT),
                arg("gid", JINT),
                arg("gids", JARRAY(JINT)),
                arg("runtime_flags", JINT),
                anon(JINT),
                anon(JINT),
                arg("rlimits", JARRAY(JARRAY(JINT))),
                arg("permitted_capabilities", JLONG),
                arg("effective_capabilities", JLONG),
            ],
        ),
    ]

    return (
        "/* Generated by gen_jni_hooks.py */\n"
        "#ifndef JNI_HOOKS_H\n"
        "#define JNI_HOOKS_H\n\n\n"
        + gen_jni_group(fork_and_specialize)
        + "\n"
        + gen_jni_group(specialize)
        + "\n"
        + gen_jni_group(server)
        + DO_HOOK_ZYGOTE
    )


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    target = root / "loader/src/injector/jni_hooks.h"
    rendered = generate()

    if sys.argv[1:] == ["--check"]:
        existing = target.read_text(encoding="utf-8")
        if existing == rendered:
            print("check-generated ok: loader/src/injector/jni_hooks.h is up to date")
            return 0
        diff = difflib.unified_diff(
            existing.splitlines(True),
            rendered.splitlines(True),
            fromfile=str(target),
            tofile="generated",
        )
        sys.stdout.writelines(list(diff)[:80])
        return 1

    target.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
