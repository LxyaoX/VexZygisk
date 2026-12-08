#include <stdlib.h>
#include <stdio.h>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <signal.h>

#include <unistd.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "daemon.h"
#include "utils.h"

#include "monitor_internal.h"
#include "zygote_targets.h"

const char *monitor_stop_reason = NULL;
struct environment_information environment_information;
enum ptracer_tracing_state tracing_state = TRACING;

static struct timespec last_zygote = {
  .tv_sec = 0,
  .tv_nsec = 0
};

int count_zygote = 0;

struct rezygiskd_status status = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_error_info = NULL
};

static int monitor_epoll_fd = -1;
static bool monitor_events_running = true;

typedef void (*monitor_event_callback_t)(void);

static bool monitor_events_init(void) {
  /* INFO: Close-on-exec, like every other descriptor this process opens. The
            events are set up before the daemon and the tracer are forked, and
            without the flag the poll fd would be inherited by both of them. */
  monitor_epoll_fd = epoll_create1(EPOLL_CLOEXEC);
  if (monitor_epoll_fd == -1) {
    PLOGE("epoll_create1");

    return false;
  }

  return true;
}

static bool monitor_events_register_event(monitor_event_callback_t event_cb, int fd, uint32_t events) {
  struct epoll_event ev = {
    .data.ptr = (void *)event_cb,
    .events = events
  };

  if (epoll_ctl(monitor_epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
    PLOGE("epoll_ctl");

    return false;
  }

  return true;
}

void monitor_events_stop(void) {
  monitor_events_running = false;
}

static void monitor_events_loop(void) {
  struct epoll_event events[2];
  while (monitor_events_running) {
    int nfds = epoll_wait(monitor_epoll_fd, events, 2, -1);
    if (nfds == -1) {
      if (errno == EINTR) continue;

      PLOGE("epoll_wait");
      monitor_events_running = false;

      break;
    }

    for (int i = 0; i < nfds; i++) {
      if (events[i].events & (EPOLLERR | EPOLLHUP)) {
        /* INFO: One bad descriptor is that descriptor's problem: the epoll
                  fd itself is not in the set it watches, so an error on a
                  member costs the member and not the loop. Stopping here
                  would end tracing for the whole boot because one socket
                  hung up. The offending fd is left for its own teardown
                  path; the data pointer is only dropped, never called on a
                  dead fd. */
        LOGE("Failed event (mask %u) on a watched fd, skipping its callback", events[i].events);

        continue;
      }

      ((monitor_event_callback_t)events[i].data.ptr)();

      if (!monitor_events_running) break;
    }
  }

  if (monitor_epoll_fd >= 0) close(monitor_epoll_fd);
  monitor_epoll_fd = -1;
}


#define MAX_RETRY_COUNT 5

/* Marker written by post-fs-data.sh during soft reboot so restarts do not trip the crash-loop guard. */
#define SOFT_REBOOT_MARKER ZYGISK_TMP_PATH "/soft-reboot"

static bool should_stop_inject(void) {
  struct timespec now = {};
  clock_gettime(CLOCK_MONOTONIC, &now);

  /* INFO: Consumed as it is read, so one replayed stage restarts the count
            once. Done before the count is touched: this exec belongs to the
            reboot, and must not also be read as the first restart of a new
            crash loop. */
  if (unlink(SOFT_REBOOT_MARKER) == 0) {
    LOGI("The boot stages were replayed around this session, restarting the zygote count");

    count_zygote = 0;
    last_zygote = now;

    return false;
  }

  if (now.tv_sec - last_zygote.tv_sec < 30)
    count_zygote++;
  else
    count_zygote = 0;

  last_zygote = now;

  return count_zygote >= MAX_RETRY_COUNT;
}


static int sigchld_signal_fd = -1;
static struct signalfd_siginfo sigchld_fdsi;
static int sigchld_status;

static pid_t *sigchld_process;
static size_t sigchld_process_count = 0;
static size_t sigchld_process_capacity = 0;
/* INFO: Every slot below this one is known to be taken, so the search for a
         free slot starts here instead of at the beginning. The array is walked
         once per fork and holds every process under trace, so starting over
         each time made a burst cost a scan of everything recorded so far. */
static size_t sigchld_process_free = 0;

/* INFO: Who holds init right now, or 0 when nobody does. Read out of
         /proc/1/status instead of inferred, because it answers the only
         question a failed seizure leaves open. */
static pid_t init_tracer_pid(void) {
  FILE *status = fopen("/proc/1/status", "re");
  if (status == NULL) return 0;

  char line[256];
  pid_t tracer = 0;

  while (fgets(line, sizeof(line), status) != NULL) {
    if (sscanf(line, "TracerPid: %d", &tracer) == 1) break;
  }

  fclose(status);

  return tracer;
}

/* INFO: Whether the process tracing init is one of ours. A second monitor
         losing the race is a normal outcome of a soft reboot - the boot stages
         replay and two of them can look at the same untraced init within
         milliseconds - and it is worth saying nothing about. A seizure held by
         anything else is the conflict the status line below exists to report.
         The two are only told apart by looking at who is holding it. */
static bool init_traced_by_monitor(void) {
  pid_t tracer = init_tracer_pid();
  if (tracer <= 0) return false;

  char path[PATH_MAX];
  snprintf(path, sizeof(path), "/proc/%d/comm", tracer);

  FILE *comm = fopen(path, "re");
  if (comm == NULL) return false;

  char name[64] = { 0 };
  /* INFO: The comm is capped at fifteen characters, which both monitor names
            fit exactly; the prefix leaves the ABI out of it. */
  bool matched = fgets(name, sizeof(name), comm) != NULL &&
                 strncmp(name, "zygisk-ptrace", sizeof("zygisk-ptrace") - 1) == 0;

  fclose(comm);

  return matched;
}

static bool claim_init_tracer(void) {
  if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
    /* INFO: In cases where, for example, 2 VexZygisks were executed, the second
               process won't be able to seize init due to limitations of ptrace.
               In this case, we should just exit the second process to avoid
               conflicts. */
    if (errno == EPERM) {
      if (init_traced_by_monitor()) {
        /* INFO: Another monitor of ours holds init. Nothing is wrong, this
                  process simply has nothing to do, and reporting it as a
                  conflict would put a failure into the manager's status for a
                  session that is working. */
        LOGD("A VexZygisk monitor is already tracing init, leaving it to that one");
      } else {
        LOGW("Another process is already tracing init");

        update_status("❌ Multiple Zygisks functioning");
      }
    } else {
      PLOGE("failed to seize init");
    }

    return false;
  }

  return true;
}

static bool sigchld_listener_init(void) {
  sigchld_process = NULL;
  sigchld_process_count = 0;
  sigchld_process_capacity = 0;

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);

  if (sigprocmask(SIG_BLOCK, &mask, NULL) == -1) {
    PLOGE("set sigprocmask");

    return false;
  }

  sigchld_signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
  if (sigchld_signal_fd == -1) {
    PLOGE("create signalfd");

    return false;
  }

  return true;
}

/* Which executable this monitor owns and how the tracer has to be told about
   it. False for anything left to another monitor. The tracer describes the fork
   path's hand-off only, so a caller that just needs the ownership answer - the
   respawn below - passes NULL instead of keeping a second copy of the table. */
static bool match_target(const char *program, const char **tracer) {
  if (!zygote_program_is_app_host(program)) return false;

  if (tracer != NULL) *tracer = "./bin/zygisk-ptrace" MONITOR_ABI;

  return true;
}

/* INFO: The hand-off leaves the target stopped and untraced. Detaching with
         SIGSTOP is what lets a fresh tracer seize a process that is already
         past its exec. */
static void launch_tracer(pid_t pid, const char *tracer) {
  LOGD("Detaching %d", pid);
  ptrace(PTRACE_DETACH, pid, 0, SIGSTOP);

  int p = fork_dont_care();

  if (p == 0) {
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d", pid);

    /* Only a later zygote exec restarts the companions: the first one has none
       yet. */
    bool restart = count_zygote > 1;

    LOGI("exec tracer command: %s trace %s%s", tracer, pid_str, restart ? " --restart" : "");

    const char *tracer_name = position_after(tracer, '/');

    char *exec_argv[5];
    int exec_argc = 0;
    exec_argv[exec_argc++] = (char *)tracer_name;
    exec_argv[exec_argc++] = "trace";
    exec_argv[exec_argc++] = pid_str;
    if (restart) exec_argv[exec_argc++] = "--restart";
    exec_argv[exec_argc] = NULL;

    execv(tracer, exec_argv);

    PLOGE("exec");

    kill(pid, SIGKILL);

    /* INFO: _exit, not exit: this fork shares the monitor's stdio
              buffers and atexit handlers. */
    _exit(1);
  } else if (p == -1) {
    PLOGE("fork");

    kill(pid, SIGKILL);
  }
}

/* INFO: get_program() is written for a single, known target: it reports a
         readlink failure as an error. A /proc sweep is the opposite case -
         most entries are kernel threads, zombies or otherwise unreadable, and
         none of that is worth a line - so the bulk scan uses this silent
         variant instead. The (deleted) suffix is stripped by the shared
         helper, so a program the kernel annotated still matches its path. */
static bool program_matches(int pid, char *buf, size_t size) {
  return read_exe_path(pid, buf, size) > 0;
}

/* INFO: The parent of a pid, or 0 when it cannot be determined. Field four of
         /proc/<pid>/stat is the ppid, but the second field is the command name
         in parentheses and may itself contain spaces and parentheses, so the
         fields are counted from the last ')' rather than from the start of the
         line. */
pid_t monitor_parent_of(int pid) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "/proc/%d/stat", pid);

  /* INFO: open/read rather than stdio on purpose. This is called once for
            every entry under /proc by the scan that looks for a target which a
            normal boot does not have, so it is called to read one bounded line
            a few hundred times and find nothing. fopen, fgets and fclose
            allocate and release a FILE and its buffer on each of those calls;
            the line wanted here is at the front of the file either way, and a
            short read still leaves the closing paren in place or returns 0. */
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd == -1) return 0;

  char line[512];
  ssize_t got = TEMP_FAILURE_RETRY(read(fd, line, sizeof(line) - 1));

  close(fd);

  if (got <= 0) return 0;

  line[got] = '\0';

  char *rparen = strrchr(line, ')');
  if (rparen == NULL) return 0;

  int ppid = 0;

  /* INFO: After the ')' come the state, then the ppid. */
  if (sscanf(rparen + 1, " %*c %d", &ppid) != 1) return 0;

  return (pid_t)ppid;
}

/* Respawn pre-existing targets (late-load / monitor restart) so init forks a fresh one under TRACEFORK. */
static void respawn_stale_targets(void) {
  DIR *proc = opendir("/proc");
  if (proc == NULL) {
    PLOGE("opendir /proc");

    return;
  }

  /* Scan /proc completely first and kill only the lowest-PID init child per target. */
  pid_t stale_zygote = 0;

  struct dirent *entry;
  while ((entry = readdir(proc)) != NULL) {
    if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;

    char *endptr = NULL;
    long pid_value = strtol(entry->d_name, &endptr, 10);
    if (endptr == entry->d_name || *endptr != '\0' || pid_value <= 1) continue;

    /* The parent is asked first: the zygote is init's own service, so it is a
       direct child of pid 1 - which no application ever is - and the answer
       costs one read of /proc/<pid>/stat. Deciding by executable first made
       this scan expensive, since every application runs app_process64. */
    if (monitor_parent_of((int)pid_value) != 1) continue;

    char program[PATH_MAX];
    if (!program_matches((int)pid_value, program, sizeof(program))) continue;

    if (!match_target(program, NULL)) continue;

    if (stale_zygote == 0 || (pid_t)pid_value < stale_zygote) stale_zygote = (pid_t)pid_value;
  }

  closedir(proc);

  if (stale_zygote == 0) return;

  LOGI("pid %d predates this monitor; killing it so init hands us a fresh one to inject", stale_zygote);

  kill(stale_zygote, SIGKILL);
}

/* Handle ptrace events from seized init (TRACEFORK notifications and signal pass-through). */
static void handle_init_event(int pid, long sigchld_status) {
  /* INFO: init going away is the end of the session this monitor was tracing
            for - the system is rebooting its userspace and no fork will be
            reported again. Neither branch below matches an exit, so without
            this the monitor would sit in TRACING while tracing nothing. */
  if (WIFEXITED(sigchld_status) || WIFSIGNALED(sigchld_status)) {
    char status_str[64];
    parse_status((int)sigchld_status, status_str, sizeof(status_str));

    LOGW("init %s, stopping the trace", status_str);

    tracing_state = STOPPED;
    monitor_stop_reason = "init exited";
    update_status(NULL);

    return;
  }

  if (STOPPED_WITH(sigchld_status, SIGTRAP, PTRACE_EVENT_FORK)) {
    /* INFO: Initialised and checked: the call fills this in only on
              success, and the line below would otherwise print whatever
              the stack held. It is a debug line, so nothing acts on the
              value - but a pid out of nowhere costs a search. */
    long child_pid = 0;
    if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid) == -1)
      PLOGE("read the pid of the process %d forked", pid);

    LOGV("Forked %ld", child_pid);
  } else if (STOPPED_WITH(sigchld_status, SIGTRAP, PTRACE_EVENT_STOP) && tracing_state == STOPPING) {
    if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) PLOGE("failed to detach init");

    tracing_state = STOPPED;

    LOGI("Stopped tracing init");

    return;
  }

  if (WIFSTOPPED(sigchld_status)) {
    if (WPTEVENT(sigchld_status) == 0) {
      if (WSTOPSIG(sigchld_status) != SIGSTOP && WSTOPSIG(sigchld_status) != SIGTSTP && WSTOPSIG(sigchld_status) != SIGTTIN && WSTOPSIG(sigchld_status) != SIGTTOU) {
        const char *sig_name = sigabbrev_np(WSTOPSIG(sigchld_status));
        LOGW("Injecting signal sent to init: %s %d", sig_name ? sig_name : "UNKNOWN", (int)WSTOPSIG(sigchld_status));

        ptrace(PTRACE_CONT, pid, 0, WSTOPSIG(sigchld_status));

        return;
      } else {
        const char *sig_name = sigabbrev_np(WSTOPSIG(sigchld_status));
        LOGW("Suppressing stop signal sent to init: %s %d", sig_name ? sig_name : "UNKNOWN", (int)WSTOPSIG(sigchld_status));
      }
    }

    ptrace(PTRACE_CONT, pid, 0, 0);
  }

  return;
}

/* INFO: Whether this pid is one of the children the monitor has taken over.
         The table only ever holds live processes, so a pid found here has a
         slot to give back when its stop arrives. */
static bool child_is_tracked(pid_t pid) {
  for (size_t i = 0; i < sigchld_process_count; i++) {
    if (sigchld_process[i] == pid) return true;
  }

  return false;
}

/* Takes over a child the monitor has not seen before, so the exec that follows
   is handled here rather than by whichever monitor owns the process next.

   The slot comes from the water mark when there is one - a launch is a burst of
   forks and then a burst of exits - and the table doubles when there is not. A
   child that cannot be recorded is detached and let run: it is stopped and under
   this monitor's control, so leaving it there would strand it. */
static void track_child(pid_t pid, int wstatus) {
  size_t slot = sigchld_process_count;

  for (size_t i = sigchld_process_free; i < sigchld_process_count; i++) {
    if (sigchld_process[i] != 0) continue;

    slot = i;

    break;
  }

  if (slot == sigchld_process_count) {
    if (sigchld_process_count == sigchld_process_capacity) {
      size_t capacity = sigchld_process_capacity == 0 ? 64 : sigchld_process_capacity * 2;

      pid_t *grown = (pid_t *)realloc(sigchld_process, sizeof(pid_t) * capacity);
      if (grown == NULL) {
        PLOGE("realloc sigchld_process");

        ptrace(PTRACE_DETACH, pid, 0, 0);

        return;
      }

      sigchld_process = grown;
      sigchld_process_capacity = capacity;
    }

    sigchld_process[sigchld_process_count] = pid;
    sigchld_process_count++;
    sigchld_process_free = sigchld_process_count;
  } else {
    sigchld_process[slot] = pid;
    sigchld_process_free = slot + 1;
  }

  ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC);

  /* INFO: The stop a newborn arrives in is the fork SIGTRAP almost always,
          but the kernel can hand over a genuine signal-delivery stop
          instead, and continuing with signal 0 eats a signal the process
          was owed. The fork trap and the job-control stops are the only
          ones swallowed; anything else is passed on. */
  int deliver = 0;
  if (WIFSTOPPED(wstatus) && WPTEVENT(wstatus) == 0) {
    int sig = WSTOPSIG(wstatus);
    if (sig != SIGTRAP && sig != SIGSTOP) deliver = sig;
  }

  ptrace(PTRACE_CONT, pid, 0, deliver);
}

/* INFO: Gives a tracked slot back. The table only ever holds live processes,
         so a pid with no slot is a double release, and the walk simply finds
         nothing. */
static void tracked_slot_release(pid_t pid) {
  for (size_t i = 0; i < sigchld_process_count; i++) {
    if (sigchld_process[i] != pid) continue;

    sigchld_process[i] = 0;
    if (i < sigchld_process_free) sigchld_process_free = i;

    break;
  }
}

/* Async two-phase tracer hand-off: request SIGSTOP on exec, launch tracer on SIGCHLD stop. */
struct pending_handover {
  /* Zero means the slot is free; pids are never 0. */
  pid_t pid;
  /* A static string - match_target hands out literals. */
  const char *tracer;
};

#define PENDING_HANDOVERS_MAX 8

static struct pending_handover pending_handovers[PENDING_HANDOVERS_MAX];

static struct pending_handover *pending_handover_find(pid_t pid) {
  for (size_t i = 0; i < PENDING_HANDOVERS_MAX; i++) {
    if (pending_handovers[i].pid == pid) return &pending_handovers[i];
  }

  return NULL;
}

static void pending_handover_drop(struct pending_handover *entry) {
  entry->pid = 0;
  entry->tracer = NULL;
}

/* INFO: The stopping half of the request: the target gets its SIGSTOP and is
         continued, so the stop is on its way while the loop gets back to
         work. */
static void hand_over_request_stop(struct pending_handover *entry) {
  LOGD("Stopping %d for its tracer", entry->pid);

  kill(entry->pid, SIGSTOP);
  ptrace(PTRACE_CONT, entry->pid, 0, 0);
}

/* INFO: The loop is ending - an EXIT command or a fatal epoll wait. A target
         asked to stop for a tracer that will never come has to be resumed, or
         it stays job-control-stopped for the rest of the boot. */
static void pending_handovers_abandon(void) {
  for (size_t i = 0; i < PENDING_HANDOVERS_MAX; i++) {
    struct pending_handover *entry = &pending_handovers[i];
    if (entry->pid == 0) continue;

    LOGW("hand-off of %d abandoned, resuming it", entry->pid);

    ptrace(PTRACE_DETACH, entry->pid, 0, SIGCONT);
    kill(entry->pid, SIGCONT);

    pending_handover_drop(entry);
  }
}

/* Phase 1 of hand-off on exec: request SIGSTOP if target is eligible; returns true when pending. */
static bool hand_over_begin(pid_t pid, const char *program) {
  if (tracing_state != TRACING) {
    LOGD("Stopped injecting %d because status is not set to tracing", pid);

    return false;
  }

  const char *tracer = NULL;

  if (!match_target(program, &tracer)) return false;

  if (zygote_program_counts_as_restart(program) && should_stop_inject()) {
    LOGW("Zygote" MONITOR_ABI " restart too many times, stop injecting");

    tracing_state = STOPPING;
    monitor_stop_reason = "Zygote crashed";
    ptrace(PTRACE_INTERRUPT, 1, 0, 0);

    return false;
  }

  struct pending_handover *entry = pending_handover_find(0);
  if (entry == NULL) {
    LOGW("no hand-off slot left, %d continues untraced", pid);

    return false;
  }

  entry->pid = pid;
  entry->tracer = tracer;

  /* Asked here rather than left to the injection: the daemon has to exist by
     the time the loader in this process connects to it. */
  if (!ensure_daemon_created()) {
    LOGW("VexZygiskd%s not running, stop injecting", MONITOR_ABI);

    tracing_state = STOPPING;
    monitor_stop_reason = "VexZygiskd not running";
    ptrace(PTRACE_INTERRUPT, 1, 0, 0);

    pending_handover_drop(entry);

    return false;
  }

  hand_over_request_stop(entry);

  return true;
}

/* Handle stop of a tracked child: finish pending hand-off, start hand-off on exec, or detach. */
static void handle_tracked_stop(pid_t pid, int wstatus) {
  struct pending_handover *pending = pending_handover_find(pid);

  if (pending != NULL) {
    /* INFO: The stop completes the hand-off. Both event spellings are taken:
             a plain SIGSTOP stop for an attached child, PTRACE_EVENT_STOP
             for one the kernel seized. */
    if (WIFSTOPPED(wstatus) && WSTOPSIG(wstatus) == SIGSTOP &&
        (WPTEVENT(wstatus) == 0 || WPTEVENT(wstatus) == PTRACE_EVENT_STOP)) {
      LOGD("hand-off of %d complete", pid);

      launch_tracer(pid, pending->tracer);

      pending_handover_drop(pending);
      tracked_slot_release(pid);

      return;
    }

    /* INFO: Anything else the child reported cancels the hand-off: an exit
              needs no detach, another signal is handed over with it, and a
              stop signal is resumed rather than left pending. */
    char status_str[64];
    parse_status(wstatus, status_str, sizeof(status_str));

    LOGW("hand-off of %d cancelled by %s", pid, status_str);

    pending_handover_drop(pending);
    tracked_slot_release(pid);

    if (WIFSTOPPED(wstatus)) {
      int deliver = WPTEVENT(wstatus) == 0 ? WSTOPSIG(wstatus) : 0;
      if (deliver == SIGSTOP) deliver = SIGCONT;

      ptrace(PTRACE_DETACH, pid, 0, deliver);
    }

    return;
  }

  if (STOPPED_WITH(wstatus, SIGTRAP, PTRACE_EVENT_EXEC)) {
    char program[PATH_MAX];
    if (get_program(pid, program, sizeof(program)) == -1) {
      LOGW("failed to get program %d", pid);

      tracked_slot_release(pid);
      ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

      return;
    }

    LOGV("%d program %s", pid, program);

    if (hand_over_begin(pid, program)) {
      /* INFO: The hand-off is pending; the tracked slot stays until the stop
                that completes it, which is one of this child's own events. */
      return;
    }

    tracked_slot_release(pid);
    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

    return;
  }

  char status_str[64];
  parse_status(wstatus, status_str, sizeof(status_str));

  LOGW("process %d received unknown sigchld_status %s", pid, status_str);

  tracked_slot_release(pid);

  if (WIFSTOPPED(wstatus)) {
    LOGV("detach process %d", pid);

    /* INFO: SIGCONT, and not 0: a plain detach leaves a process that was
              stopped by anything job-control-shaped stopped forever - a
              zygote hung there stalls the whole boot. SIGCONT undoes the
              stop on the way out, and is a no-op for a process that was
              stopped by anything else. */
    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);
  }
}

static void sigchld_listener_callback(void) {
  while (1) {
    ssize_t s = read(sigchld_signal_fd, &sigchld_fdsi, sizeof(sigchld_fdsi));
    if (s == -1) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;

      PLOGE("read signalfd");

      break;
    }

    if (s != sizeof(sigchld_fdsi)) {
      LOGE("read %zu != %zu", s, sizeof(sigchld_fdsi));

      continue;
    }

    if (sigchld_fdsi.ssi_signo != SIGCHLD) {
      LOGE("No sigchld received");

      continue;
    }

    int pid;
    while ((pid = waitpid(-1, &sigchld_status, __WALL | WNOHANG)) != 0) {
      if (pid == -1) {
        /* INFO: EINTR is retried by the loop; ECHILD simply means every child
                  is reaped. Any other error is logged once and drained here,
                  otherwise pid -1 would flow into the handling below forever. */
        if (errno == EINTR) continue;

        if (errno != ECHILD) PLOGE("waitpid");

        break;
      }

      if (pid == 1) {
        handle_init_event(pid, sigchld_status);

        continue;
      }

      if (status.supported && pid == status.daemon_pid) {
        /* INFO: break and not return: this fd is registered edge-triggered,
                  so a return that leaves queued siginfo unread is not
                  re-armed by another signal - the children of that pass
                  (a tracer's exit among them) would stay unreaped until the
                  next unrelated signal. Breaking abandons the rest of this
                  waitpid pass, which is what the failure means, and keeps
                  draining the fd. */
        if (!handle_daemon_exit(pid, sigchld_status)) break;

        continue;
      }

      if (child_is_tracked(pid)) {
        handle_tracked_stop(pid, sigchld_status);

        continue;
      }

      /* Ignore already-exited children (e.g. replaced daemon) so we never leak a tracked slot. */
      if (WIFEXITED(sigchld_status) || WIFSIGNALED(sigchld_status)) continue;

      LOGV("New process %d attached", pid);

      track_child(pid, sigchld_status);
    }
  }
}

static void sigchld_listener_stop(void) {
  if (sigchld_signal_fd >= 0) close(sigchld_signal_fd);
  sigchld_signal_fd = -1;

  if (sigchld_process != NULL) free(sigchld_process);
  sigchld_process = NULL;
  sigchld_process_count = 0;
  sigchld_process_capacity = 0;
  sigchld_process_free = 0;
}

void init_monitor(void) {
  LOGI("VexZygisk %s", ZKSU_VERSION);

  if (!monitor_status_prepare()) exit(1);

  if (!claim_init_tracer()) exit(1);

  /* INFO: Targets that predate this monitor are not forks of init and so
            never reach the TRACEFORK path; a late-load session is made
            entirely of them, so they are respawned here. Ordered after the
            seize on purpose: the fresh fork init makes in response is what
            the fork path below then catches. */
  respawn_stale_targets();

  if (!monitor_events_init()) exit(1);

  if (!rezygiskd_listener_init()) {
    LOGE("failed to create socket");

    close(monitor_epoll_fd);

    exit(1);
  }

  if (!monitor_events_register_event(rezygiskd_listener_callback, monitor_sock_fd, EPOLLIN | EPOLLET)) {
    rezygiskd_listener_stop();
    close(monitor_epoll_fd);

    exit(1);
  }

  if (!sigchld_listener_init()) {
    LOGE("failed to create signalfd");

    rezygiskd_listener_stop();
    close(monitor_epoll_fd);

    exit(1);
  }

  if (!monitor_events_register_event(sigchld_listener_callback, sigchld_signal_fd, EPOLLIN | EPOLLET)) {
    sigchld_listener_stop();
    rezygiskd_listener_stop();
    close(monitor_epoll_fd);

    exit(1);
  }

  monitor_events_loop();

  /* INFO: Once it stops the loop, we cannot access the epoll data, so we
             either manually call the stops or save to a structure. */
  rezygiskd_listener_stop();
  sigchld_listener_stop();

  /* INFO: A target stopped for a tracer that never came must be resumed
            before this process ends, or it stays stopped for the rest of the
            boot with nobody left to notice. */
  pending_handovers_abandon();

  if (status.daemon_error_info) free(status.daemon_error_info);

  if (environment_information.root_impl) free(environment_information.root_impl);
  free_environment_information();

  LOGI("Terminating VexZygisk monitor");
}

