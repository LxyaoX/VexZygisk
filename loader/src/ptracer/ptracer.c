#include <stdio.h>
#include <inttypes.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>

#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <elf.h>
#include <unistd.h>

#define LOG_TAG "zygisk-injector"

#include "misc.h"
#include "utils.h"
#include "zygisk_paths.h"

#include "remote_csoloader.h"

/* INFO: The injector is hand-mapped by the tracer rather than handed to the
           target's linker.

           dlopen would publish a soinfo, and a soinfo is what dl_iterate_phdr
           walks: the library would stay a named entry in the module list even
           once its maps stopped naming its file. Mapping the PT_LOAD segments
           here leaves no linker state at all - no soinfo, no module counter, no
           handle left to close.

           Everything the linker would have done is done by hand instead:
           relocations segment by segment, then DT_INIT and DT_INIT_ARRAY (see
           remote_csoloader.c). */

static bool inject_on_main(int pid, const char *lib_path, uintptr_t libc_init_target, uintptr_t libc_init_got_slot) {
  LOGI("injecting %s to zygote %d via GOT hook", lib_path, pid);

  /* INFO: From here until the slot is restored, every failure path has to put
            the resolved target back: leaving the poison in place means the
            next indirect call through that GOT faults, and a target resumed
            into that - detached or restarted - dies on the spot. The resolved
            address is the right value even though nothing was injected; the
            linker's lazy stub would work too, but this one is already known. */
  uintptr_t break_addr = (uintptr_t)-16;
  if (!ptrace_poke_uintptr(pid, libc_init_got_slot, break_addr)) {
    LOGE("Failed to patch GOT slot with break_addr");

    return false;
  }

  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
    PLOGE("Failed to continue to GOT break");

    ptrace_poke_uintptr(pid, libc_init_got_slot, libc_init_target);

    return false;
  }

  int status = 0;
  wait_for_trace(pid, &status, __WALL);

  if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSEGV) {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("expected SIGSEGV on __libc_init GOT call, got: %s", status_str);

    ptrace_poke_uintptr(pid, libc_init_got_slot, libc_init_target);

    return false;
  }

  struct user_regs_struct regs = { 0 };
  if (!get_regs(pid, &regs)) {
    LOGE("Failed to get regs after GOT break");

    /* INFO: The slot still holds the poison from above. Nothing here can
              reset the register state - that needs the regs get_regs failed
              to read - but leaving the GOT pointing at -16 guarantees the next
              indirect call faults too, whether this target is detached with
              SIGCONT or restarted. Putting the resolved target back is the one
              part of the recovery that is still available. */
    ptrace_poke_uintptr(pid, libc_init_got_slot, libc_init_target);

    return false;
  }

  if (!ptrace_poke_uintptr(pid, libc_init_got_slot, libc_init_target)) {
    LOGE("Failed to restore __libc_init GOT slot");

    return false;
  }

  struct user_regs_struct backup;
  memcpy(&backup, &regs, sizeof(regs));

  char pid_str[11];
  snprintf(pid_str, sizeof(pid_str), "%d", pid);

  struct maps_info *map = parse_maps(pid_str);
  if (!map) {
    LOGE("Failed to parse remote maps after GOT break");

    backup.REG_IP = (long)libc_init_target;
    set_regs(pid, &backup);

    return false;
  }

  struct maps_info *local_map = parse_maps("self");
  if (!local_map) {
    LOGE("Failed to parse local maps");

    free_maps(map);
    backup.REG_IP = (long)libc_init_target;
    set_regs(pid, &backup);

    return false;
  }

  void *libc_return_addr = find_module_return_addr(map, "libc.so");
  if (!libc_return_addr) {
    LOGE("Failed to find a return address in the target");

    free_maps(local_map);
    free_maps(map);
    backup.REG_IP = (long)libc_init_target;
    set_regs(pid, &backup);

    return false;
  }

  uintptr_t remote_base = 0;
  size_t remote_size = 0;
  uintptr_t injector_entry = 0;

  bool mapped = remote_csoloader_load_and_resolve_entry(pid, &regs, map, local_map, lib_path,
                                                       &remote_base, &remote_size, &injector_entry);
  uintptr_t syscall_gadget = mapped ? find_syscall_gadget(pid, map) : 0;

  free_maps(local_map);
  free_maps(map);

  if (!mapped) {
    LOGE("Remote CSOLoader mapping failed");

    backup.REG_IP = (long)libc_init_target;
    set_regs(pid, &backup);

    return false;
  }

  long entry_args[2] = {
    (long)remote_base,
    (long)remote_size
  };

  remote_call(pid, &regs, injector_entry, (uintptr_t)libc_return_addr, entry_args, 2);

  /* INFO: A fault inside the entry leaves the instruction pointer somewhere
             other than the return address remote_call planted. That is the one
             signal the call gives, and it is enough to call this a failure. */
  if ((uintptr_t)regs.REG_IP != (uintptr_t)libc_return_addr) {
    LOGE("injector entry faulted at %p", (void *)regs.REG_IP);

    if (syscall_gadget && remote_base && remote_size) {
      long unmap_args[2] = { (long)remote_base, (long)remote_size };
      struct user_regs_struct unmap_regs = backup;
      remote_syscall(pid, &unmap_regs, syscall_gadget, SYS_munmap, unmap_args, 2);
    }

    backup.REG_IP = (long)libc_init_target;
    set_regs(pid, &backup);

    return false;
  }

  /* INFO: Restore from `backup`, not from `regs`: every remote call has been
             mutating `regs` (arguments, SP, and the BTYPE field remote_call
             clears), and the tracee has to resume with the register state it
             was interrupted in - the target validates its own BTI pad once it
             runs again. Only the instruction pointer is redirected, back to the
             real __libc_init now that the GOT slot holds it again. */
  backup.REG_IP = (long)libc_init_target;
  if (!set_regs(pid, &backup)) return false;

  LOGD("injection complete, instruction pointer reset to __libc_init (%p)", (void *)libc_init_target);

  return true;
}

#define WAIT_OR_DIE wait_for_trace(pid, &status, __WALL);
#define CONT_OR_DIE                           \
  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) { \
    PLOGE("cont");                            \
                                              \
    return false;                             \
  }

bool trace_zygote(int pid, bool exit_kill) {
  LOGI("start tracing %d (tracer %d)", pid, getpid());

  int status = 0;

  struct kernel_version version = parse_kversion();

  /* EXITKILL keeps a tracer death from leaving a traced zygote behind, and
     TRACESECCOMP lets wait_for_trace skip seccomp events. EXITKILL is the
     caller's decision: it is the right trade for a zygote the monitor restarts
     anyway, and the first trace of a boot runs without it because a failure
     there is handled by detaching instead. */
  long seize_options = 0;
  if (version.major > 3 || (version.major == 3 && version.minor >= 8)) {
    seize_options = PTRACE_O_TRACESECCOMP;
    if (exit_kill) seize_options |= PTRACE_O_EXITKILL;
  }

  if (ptrace(PTRACE_SEIZE, pid, 0, seize_options) == -1) {
    PLOGE("seize");

    return false;
  }

  WAIT_OR_DIE;

  kill(pid, SIGCONT);
  if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
    PLOGE("PTRACE_SYSCALL");
    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

    return false;
  }

  int syscall_stop_status;
  if (!wait_for_ptrace_syscall_stop(pid, &syscall_stop_status)) {
    LOGE("Failed to reach initial syscall stop");
    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

    return false;
  }

  uintptr_t libc_init_got_slot = 0, libc_init_resolved = 0;
  if (!wait_linker_ready(pid, &libc_init_resolved, &libc_init_got_slot)) {
    LOGE("Failed to wait for linker ready for injection");

    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

    return false;
  }

  LOGD("Resolved __libc_init at %p (GOT slot %p)", (void *)libc_init_resolved, (void *)libc_init_got_slot);

  /* `status` intentionally still holds the stop observed right after the seize:
     the waits above only synchronized the syscall-stop and the linker. SEIZE
     stops with SIGSTOP, either as PTRACE_EVENT_STOP or as a plain SIGSTOP
     (event 0) when the monitor already stopped the target for the hand-off. */
  int stop_event = (int)((unsigned int)status >> 16);
  if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP &&
      (stop_event == PTRACE_EVENT_STOP || stop_event == 0)) {
    char *lib_path = ZYGISK_LOADER_LIB;
    if (!inject_on_main(pid, lib_path, libc_init_resolved, libc_init_got_slot)) {
      LOGE("failed to inject");
      ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

      return false;
    }

    LOGD("inject done, continue process");
    if (kill(pid, SIGCONT)) {
      PLOGE("kill");

      return false;
    }

    CONT_OR_DIE
    WAIT_OR_DIE

    if (STOPPED_WITH(status, SIGTRAP, PTRACE_EVENT_STOP)) {
      CONT_OR_DIE
      WAIT_OR_DIE
    }

    if (STOPPED_WITH(status, SIGCONT, 0)) {
      LOGD("received SIGCONT");

      /* INFO: Due to kernel bugs, fixed in 5.16+, ptrace_message (msg of
             PTRACE_GETEVENTMSG) may not represent the current state of
             the process. Because we set some options, which alters the
             ptrace_message, we need to call PTRACE_SYSCALL to reset the
             ptrace_message to 0, the default/normal state.
        */
      ptrace(PTRACE_SYSCALL, pid, 0, 0);

      WAIT_OR_DIE

      ptrace(PTRACE_DETACH, pid, 0, SIGCONT);
    } else {
      char status_str[64];
      parse_status(status, status_str, sizeof(status_str));

      /* INFO: The injection is already complete, so this is a detach and not
                a failure: reporting one would have the caller kill an
                injected, working target. The stop's own signal is handed
                over on detach when there is one to hand - a delivery stop
                the target still owes - and nothing for a ptrace event,
                which is a notification and not a signal. */
      LOGW("Expected SIGTRAP or a direct SIGCONT after injection, found: %s; detaching", status_str);

      int event = (int)((unsigned int)status >> 16);
      int deliver = event == 0 && WIFSTOPPED(status) ? WSTOPSIG(status) : 0;

      ptrace(PTRACE_DETACH, pid, 0, deliver);

      return true;
    }
  } else {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("Expected SIGSTOP (event: EVENT_STOP), found: %s", status_str);

    ptrace(PTRACE_DETACH, pid, 0, 0);

    return false;
  }

  return true;
}
