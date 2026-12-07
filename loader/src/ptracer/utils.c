#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#include <inttypes.h>
#include <linux/limits.h>

#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/stat.h>

#include "elf_util.h"

#include "utils.h"
#include "vexcore.h"

/* aarch64 only: the tracer traces the bitness it runs as, so there is no
   second register file to pick between. */
#define REG_RET regs[0]
#define REG_SYSNR regs[8]

/* INFO: The branch the CPU believes it took, kept in PSTATE bits 10-11. A value
         of 0b11 means the last branch was an indirect jump, and a BTI landing
         pad rejects that: remote_call clears it before redirecting the tracee. */
#define AARCH64_PSTATE_BTYPE_MASK (3ull << 10)

ssize_t write_proc(int pid, uintptr_t remote_addr, const void *buf, size_t len) {
  LOGV("write to remote addr %" PRIxPTR " size %zu", remote_addr, len);

  struct iovec local = {
    .iov_base = (void *)buf,
    .iov_len = len
  };

  struct iovec remote = {
    .iov_base = (void *)remote_addr,
    .iov_len = len
  };

  ssize_t l = process_vm_writev(pid, &local, 1, &remote, 1, 0);
  if (l == -1) PLOGE("process_vm_writev");
  else if ((size_t)l != len) LOGW("not fully written: %zu, expected %zu", l, len);

  return l;
}

ssize_t read_proc(int pid, uintptr_t remote_addr, void *buf, size_t len) {
  struct iovec local = {
    .iov_base = (void *)buf,
    .iov_len = len
  };

  struct iovec remote = {
    .iov_base = (void *)remote_addr,
    .iov_len = len
  };

  ssize_t l = process_vm_readv(pid, &local, 1, &remote, 1, 0);
  if (l == -1) PLOGE("process_vm_readv");
  else if ((size_t)l != len) LOGW("not fully read: %zu, expected %zu", l, len);

  return l;
}

bool get_regs(int pid, struct user_regs_struct *regs) {
  struct iovec iov = {
    .iov_base = regs,
    .iov_len = sizeof(struct user_regs_struct)
  };

  if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
    PLOGE("GETREGSET");

    return false;
  }

  return true;
}

bool set_regs(int pid, struct user_regs_struct *regs) {
  struct iovec iov = {
    .iov_base = regs,
    .iov_len = sizeof(struct user_regs_struct)
  };

  if (ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
    PLOGE("SETREGSET");

    return false;
  }

  return true;
}

/* INFO: The part of the path after the last separator. */
const char *position_after(const char *str, const char needle) {
  const char *positioned = strrchr(str, needle);
  return positioned ? positioned + 1 : str;
}

/* INFO: The "return address" handed to a remote call is deliberately picked
           from a non-executable mapping of the module: returning into it faults
           with SIGSEGV, which remote_call() recognizes as the end of the call.
           Do not "fix" the PROT_EXEC skip below, the fault is the mechanism. */
void *find_module_return_addr(struct maps_info *map, const char *suffix) {
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry *m = &map->maps[i];
    const char *file_name;

    if (!m->path || (m->perms & PROT_EXEC)) continue;

    file_name = position_after(m->path, '/');
    size_t suffix_len = strlen(suffix);
    if (strlen(file_name) < suffix_len || strncmp(file_name, suffix, suffix_len) != 0) continue;

    return (void *)m->start;
  }

  return NULL;
}

/* INFO: Locating a module is needed for two different things - its load base,
           and the file the local process mapped it from. Both live on the same
           maps entry, so the search sits here once and the two helpers below
           are thin wrappers over it.

           `file` may be a bare soname ("libdl.so") or the full path a maps
           entry carries ("/apex/com.android.runtime/lib64/bionic/libdl.so"),
           so a caller may hand over whichever spelling it holds.

           A maps path is normally the full location a library was loaded from,
           which is why the basename is compared and not the whole string. The
           comparison is exact on the basename rather than a prefix match: on
           Android "libdl.so" also appears as "libdl.so.1", and matching that
           would hand back the wrong image. */
static const struct map_entry *find_module_entry(const struct maps_info *map, const char *file) {
  const char *file_base = position_after(file, '/');
  const struct map_entry *basename_match = NULL;

  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry *m = &map->maps[i];
    if (!m->path || m->offset != 0) continue;

    if (strcmp(m->path, file) == 0) return m;

    if (basename_match == NULL && strcmp(position_after(m->path, '/'), file_base) == 0) {
      basename_match = m;
    }
  }

  return basename_match;
}

/* INFO: The symbol is looked up in the image the local process has `module`
           mapped from, and the path for that comes from the maps entry itself
           rather than from the name the caller used.

           That detail is the fix. A caller names a module by bare soname
           ("libdl.so"), and opening that string is a path lookup: open() knows
           nothing about the linker's namespaces, so it failed on every call,
           the image came back NULL and every symbol lookup returned NULL.
           dlopen_inject() could not resolve even dlopen itself, so the
           injection never started - and a release build compiles every log
           away, which is why it did so in silence.

           The local maps entry carries an absolute path, and that path is what
           gets opened. The offset found this way is the symbol's virtual
           address inside the image, which is what makes the remote address
           below valid: both processes run the same file, so the same offset
           lands on the same code.

           dlopen() by soname is the fallback, for a module that was mapped from
           something without a path on disk. */
void *find_func_addr(struct maps_info *local_info, struct maps_info *remote_info, const char *module, const char *func) {
  const struct map_entry *remote_entry = find_module_entry(remote_info, module);
  if (remote_entry == NULL) {
    LOGE("module %s is not mapped in the target", module);

    return NULL;
  }

  const struct map_entry *local_entry = find_module_entry(local_info, module);
  uintptr_t remote_base = (uintptr_t)remote_entry->start;
  uintptr_t addr = 0;

  /* Prefer the matching local image (safe for IFUNC), else parse the target's exact file on disk
     (handles bootstrap vs APEX path mismatches between early-boot tracer and zygote). */
  if (local_entry != NULL && local_entry->path != NULL &&
      remote_entry->path != NULL && strcmp(local_entry->path, remote_entry->path) == 0) {
    uintptr_t local_base = (uintptr_t)local_entry->start;
    ElfImg *mod = ElfImg_create(local_entry->path, (void *)local_base);
    if (mod != NULL) {
      ElfW(Addr) sym = getSymbAddress(mod, func);
      if (sym != 0) addr = remote_base + ((uintptr_t)sym - local_base);
      ElfImg_destroy(mod);
    }
  } else if (remote_entry->path != NULL) {
    ElfImg *mod = ElfImg_create(remote_entry->path, (void *)remote_base);
    if (mod != NULL) {
      ElfW(Addr) sym = getSymbAddress(mod, func);
      if (sym != 0) addr = (uintptr_t)sym;
      ElfImg_destroy(mod);
    }
  }

  if (addr == 0 && local_entry != NULL) {
    uintptr_t local_base = (uintptr_t)local_entry->start;
    void *lib = dlopen(position_after(module, '/'), RTLD_NOW);
    if (lib != NULL) {
      uintptr_t sym = (uintptr_t)dlsym(lib, func);
      dlclose(lib);
      if (sym != 0) addr = remote_base + (sym - local_base);
    } else {
      LOGW("dlopen(%s) failed: %s", module, dlerror());
    }
  }

  if (addr == 0) {
    LOGE("failed to find symbol %s in %s", func, module);

    return NULL;
  }

  LOGD("found remote %s!%s at %p (remote base %p)", module, func, (void *)addr, (void *)remote_base);

  return (void *)addr;
}

static void align_stack(struct user_regs_struct *regs, long preserve) {
  /* INFO: REG_SP is unsigned, so the preserve area is subtracted first and
            the result masked to 16 bytes before it is read back as a pointer. */
  regs->REG_SP = (uintptr_t)((intptr_t)(regs->REG_SP - preserve) & ~0xf);
}

uintptr_t remote_call(int pid, struct user_regs_struct *regs, uintptr_t func_addr, uintptr_t return_addr, long *args, size_t args_size) {
  align_stack(regs, 0);

  /* INFO: BTYPE so jumping into the callee is accepted by the CPU. The
             tracer intercepted the target on an indirect branch - the linker's
             jump to __libc_init through the poisoned GOT slot - which left
             BTYPE at 0b11 (indirect jump). Every bionic library on a BTI
             enabled device starts with a BTI landing pad that only accepts
             0b01 (direct call) or 0b10 (indirect call); arriving with 0b11
             makes the CPU treat the branch as a JOP attempt and raise SIGILL
             instead of running the function.

             Every remote call in this file clears it, whatever the branch is
             about to reach: an ordinary function here, a vDSO entry elsewhere. */
  regs->pstate &= ~AARCH64_PSTATE_BTYPE_MASK;

  LOGV("calling remote function %" PRIxPTR " args %zu", func_addr, args_size);

  for (size_t i = 0; i < args_size; i++) {
    LOGV("arg %p", (void *)args[i]);
  }

  for (size_t i = 0; i < args_size && i < 8; i++) {
    regs->regs[i] = args[i];
  }

  if (args_size > 8) {
    long remain = (args_size - 8) * sizeof(long);
    align_stack(regs, remain);

    /* INFO: Checked, like every other write into the target: a short or
              failed copy would have the callee read its stack arguments from
              whatever the target's stack already held, and answer a question
              nobody asked with a pointer nobody wrote. */
    if (write_proc(pid, (uintptr_t)regs->REG_SP, &args[8], remain) != remain) {
      LOGE("failed to write the stack arguments of the remote call");

      return 0;
    }
  }

  regs->regs[30] = return_addr;
  regs->REG_IP = func_addr;

  if (!set_regs(pid, regs)) {
    LOGE("failed to set regs");

    return 0;
  }

  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
    PLOGE("PTRACE_CONT");

    return 0;
  }

  int status = 0;
  wait_for_trace(pid, &status, __WALL);
  if (!WIFSTOPPED(status)) {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));
    LOGE("remote call target not stopped: %s", status_str);

    return 0;
  }

  if (!get_regs(pid, regs)) {
    LOGE("failed to get regs after call");

    return 0;
  }

  if (WSTOPSIG(status) == SIGSEGV) {
    if ((uintptr_t)regs->REG_IP != return_addr) {
      LOGE("wrong return addr %p", (void *) regs->REG_IP);

      return 0;
    }

    return regs->REG_RET;
  } else {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("stopped by other reason %s at addr %p", status_str, (void *)regs->REG_IP);

    /* INFO: SIGILL here is almost always a BTI landing pad refusing the
               branch, which means the BTYPE clear above did not reach the CPU
               for this call. Say so outright: the generic message above reads
               like an unrelated stop and sends the reader hunting elsewhere. */
    if (WSTOPSIG(status) == SIGILL) {
      LOGE("remote call to %" PRIxPTR " raised SIGILL - branch target rejected (BTYPE %lu)",
           func_addr, (unsigned long)((regs->pstate >> 10) & 3));
    }
  }

  return 0;
}

bool elf_vaddr_to_off(const ElfW(Phdr) *phdr, int phnum, ElfW(Addr) vaddr, off_t *out_off) {
  /* INFO: pread wants a file offset; the PT_LOAD segment covering the address
             supplies the bias between the two. */
  for (int i = 0; i < phnum; i++) {
    if (phdr[i].p_type != PT_LOAD) continue;

    ElfW(Addr) seg_start = phdr[i].p_vaddr;
    ElfW(Addr) seg_end = seg_start + phdr[i].p_filesz;

    if (vaddr < seg_start || vaddr >= seg_end) continue;

    *out_off = (off_t)phdr[i].p_offset + (off_t)(vaddr - seg_start);

    return true;
  }

  return false;
}

uintptr_t find_syscall_gadget(int pid, struct maps_info *remote_map) {
  /* INFO: The one instruction a remote syscall needs. vDSO is searched first:
             it is mapped in every process and its text is small and stable. */
  const uint32_t svc_insn = 0xD4000001;
  const size_t insn_size = sizeof(svc_insn);

  for (int vdso_pass = 1; vdso_pass >= 0; vdso_pass--) {
    for (size_t i = 0; i < remote_map->length; i++) {
      const struct map_entry *m = &remote_map->maps[i];

      bool is_vdso = m->path != NULL && strstr(m->path, "[vdso]") != NULL;
      if (!(m->perms & PROT_EXEC) || is_vdso != (vdso_pass != 0)) continue;

      /* INFO: Bounded, so one large executable mapping cannot turn the scan
                into a multi-megabyte copy out of the target. */
      size_t region_size = (size_t)(m->end - m->start);
      size_t limit = vdso_pass ? 0x10000 : 0x100000;

      if (region_size > limit) region_size = limit;

      uint8_t *buf = malloc(region_size);
      if (buf == NULL) continue;

      if (read_proc(pid, m->start, buf, region_size) != (ssize_t)region_size) {
        free(buf);

        continue;
      }

      for (size_t j = 0; j + insn_size <= region_size; j += insn_size) {
        if (memcmp(buf + j, &svc_insn, insn_size) != 0) continue;

        uintptr_t addr = (uintptr_t)m->start + j;

        LOGD("found a syscall gadget in %s at offset %#zx",
             vdso_pass ? "[vdso]" : (m->path != NULL ? m->path : "<anon>"), j);

        free(buf);

        return addr;
      }

      free(buf);
    }
  }

  LOGE("failed to find a syscall gadget in the target");

  return 0;
}

long remote_syscall(int pid, struct user_regs_struct *regs, uintptr_t syscall_gadget,
                    long sysnr, long *args, size_t args_size) {
  LOGV("remote syscall %ld with %zu args through the gadget at %p", sysnr, args_size, (void *)syscall_gadget);

  struct user_regs_struct saved;
  if (!get_regs(pid, &saved)) {
    LOGE("failed to read the target regs before the remote syscall");

    return -1;
  }

  /* INFO: x8 carries the number and x0-x5 the arguments; the rest are zeroed
             so a stale value cannot be read as an argument by the entry path.
             BTYPE is cleared for the same reason remote_call clears it: the
             gadget is reached by an indirect branch, and a BTI aware CPU
             rejects that without it. */
  regs->regs[8] = sysnr;
  for (size_t i = 0; i < 6; i++) regs->regs[i] = 0;
  for (size_t i = 0; i < args_size && i < 6; i++) regs->regs[i] = args[i];

  regs->REG_IP = syscall_gadget;
  regs->pstate &= ~AARCH64_PSTATE_BTYPE_MASK;

  long ret = -1;

  if (!set_regs(pid, regs)) {
    LOGE("failed to set regs for the remote syscall");

    goto restore;
  }

  /* INFO: Two stops, entering the syscall and leaving it. The result is in x0
             once the second one is observed. */
  for (int i = 0; i < 2; i++) {
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
      PLOGE("PTRACE_SYSCALL");

      ret = -1;

      goto restore;
    }

    int status;

    if (!wait_for_ptrace_syscall_stop(pid, &status)) goto restore;
  }

  if (!get_regs(pid, regs)) {
    LOGE("failed to read the target regs after the remote syscall");

    ret = -1;

    goto restore;
  }

  ret = (long)regs->REG_RET;

  LOGV("remote syscall %ld returned %ld", sysnr, ret);

restore:
  *regs = saved;

  if (!set_regs(pid, regs)) LOGE("failed to restore the target regs after the remote syscall");

  return ret;
}

int fork_dont_care() {
  pid_t pid = fork();

  if (pid < 0) {
    PLOGE("fork 1");
  } else if (pid == 0) {
    pid = fork();

    /* INFO: _exit, not exit: this intermediate fork still carries the
              tracer's stdio buffers, and flushing them here would duplicate
              the output the parent is about to produce. */
    if (pid < 0) {
      /* INFO: A second failure here used to fall through and hand -1 back to
                the caller. The caller only ever looks for 0, so that process
                did not exec the tracer and did not exit either: it carried on
                into the event loop as a second monitor, and every pass through
                it forked again. Nothing above it is left to report the failure
                to - the process that forked this one has already reaped it -
                so it ends here. */
      PLOGE("fork 2");

      _exit(1);
    } else if (pid > 0) {
      _exit(0);
    }
  } else {
    int status;
    waitpid(pid, &status, __WALL);
  }

  return pid;
}

/* INFO: The relocation type and the two halves of `r_info` are read on the
         Rust side now, along with the walk that needs them - see
         find_jump_slot_got_offset below and rust/vexcore/src/got.rs. The
         architecture is still this build's single one, so the constants moved
         with the code that uses them rather than staying here as something
         nothing reads.
*/
/* INFO: The PLT/GOT lookup, forwarded to the Rust half (see vexcore.h).

         What it does - open the file, walk the program headers to the dynamic
         table, then the dynamic table to the relocation and symbol tables, and
         compare names until the one asked for turns up - has not changed; the
         version that did it here allocated the program headers and the dynamic
         section before reading them, and checked every read and every offset by
         hand. The Rust one reads each entry into a local instead, and a read
         that comes up short ends the walk rather than leaving a half-filled
         structure to be interpreted.

         The failure is logged here rather than on the other side: this is the
         only place that knows which symbol in which file was being looked for,
         and the caller's own message would have said no more than "not found". */
static bool find_jump_slot_got_offset(const char *elf_path, const char *symbol, uintptr_t *out_bias, uintptr_t *out_got_off) {
  uint64_t bias = 0;
  uint64_t got_off = 0;

  if (!vexcore_got_offset(elf_path, symbol, &bias, &got_off)) {
    LOGW("No PLT slot for %s in %s", symbol, elf_path);

    return false;
  }

  *out_bias = (uintptr_t)bias;
  *out_got_off = (uintptr_t)got_off;

  return true;
}

bool wait_linker_ready(int pid, uintptr_t *out_libc_init_resolved, uintptr_t *out_libc_init_got_slot) {
  char pid_str[11];
  snprintf(pid_str, sizeof(pid_str), "%d", pid);

  struct maps_info *remote_map = parse_maps(pid_str);
  if (!remote_map) {
    LOGE("Failed to parse remote maps for pid %d", pid);

    return false;
  }

  bool found = false;
  uintptr_t libc_exec_start = 0, libc_exec_end = 0;
  for (size_t i = 0; i < remote_map->length; i++) {
    const struct map_entry *m = &remote_map->maps[i];
    if (!m->path) continue;

    if ((m->perms & PROT_EXEC) && strcmp(position_after(m->path, '/'), "libc.so") == 0) {
      if (libc_exec_start == 0 || m->start < libc_exec_start) libc_exec_start = m->start;
      if (m->end > libc_exec_end) libc_exec_end = m->end;
    }

    if (found || m->offset != 0 || !strstr(m->path, "app_process")) continue;

    uintptr_t bias = 0, got_off = 0;
    if (!find_jump_slot_got_offset(m->path, "__libc_init", &bias, &got_off)) {
      LOGD("Failed to find __libc_init in JMPREL of '%s'", m->path);

      free_maps(remote_map);

      return false;
    }

    *out_libc_init_got_slot = ((uintptr_t)m->start - bias) + got_off;
    found = true;
  }

  free_maps(remote_map);

  if (!found) {
    LOGE("Failed to find an app_process mapping for pid %d", pid);

    return false;
  }

  uintptr_t initial_value = 0;
  if (read_proc(pid, *out_libc_init_got_slot, &initial_value, sizeof(initial_value)) != sizeof(initial_value)) {
    LOGE("Failed to read initial value of __libc_init GOT slot at 0x%" PRIxPTR, *out_libc_init_got_slot);

    return false;
  }

  /* Linker already resolved __libc_init before we attached. */
  if (libc_exec_start != 0 && initial_value >= libc_exec_start && initial_value < libc_exec_end) {
    *out_libc_init_resolved = initial_value;
    LOGI("__libc_init already resolved at 0x%" PRIxPTR " (pid %d)", initial_value, pid);

    return true;
  }

  /* INFO: The loop below steps the target one syscall at a time until the
            linker writes the resolved address into the slot. That normally
            happens within the first few steps. If it does not, stepping
            forever would leave the target parked in ptrace-stop with the whole
            injection waiting on it, so the wait is bounded: the caller detaches
            and lets the process carry on without injection. */
  struct timespec deadline;
  clock_gettime(CLOCK_MONOTONIC, &deadline);
  deadline.tv_sec += 5;

  while (1) {
    uintptr_t current_value = 0;
    if (read_proc(pid, *out_libc_init_got_slot, &current_value, sizeof(current_value)) != sizeof(current_value)) {
      LOGE("Failed to read current value of __libc_init GOT slot at 0x%" PRIxPTR, *out_libc_init_got_slot);

      return false;
    }

    if (current_value != initial_value) {
      *out_libc_init_resolved = current_value;

      LOGI("Resolved __libc_init (0x%" PRIxPTR " -> 0x%" PRIxPTR ", pid %d)", initial_value, current_value, pid);

      return true;
    }

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec > deadline.tv_sec ||
        (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
      LOGE("Timed out waiting for __libc_init to resolve in pid %d", pid);

      return false;
    }

    /* INFO: Step to the next syscall */
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
      PLOGE("ptrace PTRACE_SYSCALL");

      return false;
    }

    int status = 0;
    if (!wait_for_ptrace_syscall_stop(pid, &status)) {
      LOGE("wait_for_ptrace_syscall_stop failed");

      return false;
    }
  }
}

bool ptrace_poke_uintptr(pid_t pid, uintptr_t addr, uintptr_t value) {
  /* INFO: Only whole-word slots are written (the GOT entry of __libc_init),
            so a plain POKEDATA at the address is enough; POKEDATA itself
            refuses unaligned addresses instead of corrupting the word. */
  errno = 0;
  if (ptrace(PTRACE_POKEDATA, pid, (void *)addr, (void *)value) == -1) {
    PLOGE("ptrace pokedata at 0x%" PRIxPTR, addr);

    return false;
  }

  return true;
}

bool wait_for_ptrace_syscall_stop(int pid, int *status) {
  int step_retries = 0;
  while (1) {
    pid_t waited = waitpid(pid, status, __WALL);
    if (waited == -1) {
      if (errno == EINTR) continue;

      PLOGE("waitpid");

      return false;
    }

    if (waited != pid) continue;

    if (!WIFSTOPPED(*status)) {
      char status_str[64];
      parse_status(*status, status_str, sizeof(status_str));
      LOGE("Remote syscall stop is not ptrace-stop: %s", status_str);

      return false;
    }

    int stop_sig = WSTOPSIG(*status);
    int stop_event = (*status >> 16) & 0xff;
    bool is_syscall_stop = stop_event == 0 && (stop_sig == SIGTRAP || stop_sig == (SIGTRAP | 0x80));

    if ((stop_sig == SIGSTOP || stop_sig == SIGTRAP) && stop_event == PTRACE_EVENT_STOP) {
      if (step_retries++ >= 4) {
        char status_str[64];
        parse_status(*status, status_str, sizeof(status_str));
        LOGE("Remote syscall stuck in ptrace-stop: %s", status_str);

        return false;
      }

      LOGV("Remote syscall got pending ptrace-stop, retrying (retry %d)", step_retries);

      if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
        PLOGE("PTRACE_SYSCALL retry");

        return false;
      }

      continue;
    }

    if (is_syscall_stop) return true;

    /* Forward benign signal-delivery stops and keep stepping to the syscall stop. */
    if (stop_event == 0 && (stop_sig == SIGCHLD || stop_sig == SIGCONT)) {
      if (ptrace(PTRACE_SYSCALL, pid, 0, stop_sig) == -1) {
        PLOGE("PTRACE_SYSCALL signal forward");

        return false;
      }

      continue;
    }

    char status_str[64];
    parse_status(*status, status_str, sizeof(status_str));
    LOGE("Remote syscall unexpected stop: %s", status_str);

    return false;
  }
}

static bool tracee_skip_syscall(int pid) {
  struct user_regs_struct regs;
  if (!get_regs(pid, &regs)) {
    LOGE("Failed to get seccomp regs");

    return false;
  }

  regs.REG_SYSNR = -1;
  if (!set_regs(pid, &regs)) {
    LOGE("Failed to set seccomp regs");

    return false;
  }

  /* INFO: Best effort — it might not work, don't fail for the SETREGSET */
  int sysnr = -1;
  struct iovec iov = {
    .iov_base = &sysnr,
    .iov_len = sizeof(int),
  };
  ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &iov);

  return true;
}

void wait_for_trace(int pid, int *status, int flags) {
  while (1) {
    pid_t result = waitpid(pid, status, flags);
    if (result == -1) {
      if (errno == EINTR) continue;

      PLOGE("wait %d failed", pid);

      /* INFO: Hand the caller a synthetic "exited with 255" status so it can
                detect the failed wait instead of reading a stale status. */
      *status = W_EXITCODE(255, 0);

      return;
    }

    /* INFO: We'll fork there. This will signal SIGCHLD. The delivery stop is
               re-injected rather than swallowed - continuing with signal 0
               would drop it, and the target's own SIGCHLD handling (a waiter,
               a handler) never sees a child it was owed - while a group-stop
               variant is continued plain, the same way any other group-stop
               is. */
    if (WIFSTOPPED(*status) && WSTOPSIG(*status) == SIGCHLD) {
      bool group_stop = (*status >> 16) == PTRACE_EVENT_STOP;
      LOGI("process %d stopped by SIGCHLD%s, continue", pid, group_stop ? " (group-stop)" : "");

      ptrace(PTRACE_CONT, pid, 0, group_stop ? 0 : SIGCHLD);

      continue;
    } else if (*status >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) {
      /* INFO: If the syscall cannot be skipped, continuing would execute the
                trapped exit_group and the tracer holds EXITKILL — detach
                instead, which releases the tracee alive and lets the caller
                see the failure through the synthetic status. */
      if (!tracee_skip_syscall(pid)) {
        LOGE("Failed to skip the trapped syscall, detaching %d", pid);

        ptrace(PTRACE_DETACH, pid, 0, 0);

        *status = W_EXITCODE(255, 0);

        return;
      }

      ptrace(PTRACE_CONT, pid, 0, 0);

      continue;
    } else if (!WIFSTOPPED(*status)) {
      char status_str[64];
      parse_status(*status, status_str, sizeof(status_str));

      LOGE("process %d not stopped for trace: %s", pid, status_str);

      /* INFO: Return the status to the caller instead of killing the tracer */
      return;
    }

    return;
  }
}

void parse_status(int status, char *buf, size_t len) {
  snprintf(buf, len, "0x%x ", status);

  if (WIFEXITED(status)) {
    snprintf(buf + strlen(buf), len - strlen(buf), "exited with %d", WEXITSTATUS(status));
  } else if (WIFSIGNALED(status)) {
    int sig = WTERMSIG(status);
    const char *name = sigabbrev_np(sig);
    snprintf(buf + strlen(buf), len - strlen(buf), "signaled with %s(%d)", name ? name : "UNKNOWN", sig);
  } else if (WIFSTOPPED(status)) {
    int stop_sig = WSTOPSIG(status);
    const char *name = sigabbrev_np(stop_sig);
    snprintf(buf + strlen(buf), len - strlen(buf), "stopped by signal %s (event: %s)", name ? name : "UNKNOWN", parse_ptrace_event(status));
  } else {
    snprintf(buf + strlen(buf), len - strlen(buf), "unknown");
  }
}

int get_program(int pid, char *buf, size_t size) {
  if (read_exe_path(pid, buf, size) == -1) {
    PLOGE("readlink /proc/%d/exe", pid);

    return -1;
  }

  return 0;
}
