#!/usr/bin/env python3
"""Chaos tests for the service lifecycle of nyx (Linux only)."""

import argparse
import ctypes
import json
import os
import random
import re
import resource
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICE = str(HERE / "service.py")
TAG = "NYX_CHAOS_ID"

MODES = ("event", "poll", "init")
WATCHES = ("plain", "slow", "stubborn", "custom")

CONVERGE_TIMEOUT = 20
SHUTDOWN_TIMEOUT = 40
REQUEST_TIMEOUT = 45
# outlives one polling_interval plus the fixed start delay of nyx
HOLD = 1.8
# SIGKILL is not awaited by nyx, so a short overlap is legitimate
MAX_OVERLAP = 1.0

PR_SET_CHILD_SUBREAPER = 36
NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
INIT_PID_NS = "pid:[4026531836]"


class Violation(Exception):
    pass


@dataclass(frozen=True)
class Proc:
    pid: int
    inner_pid: int  # pid as seen by nyx in its own pid namespace
    ppid: int
    role: str


def read_proc(pid, zombies):
    base = f"/proc/{pid}"
    try:
        status = dict(
            line.split(":\t", 1)
            for line in Path(base, "status").read_text().splitlines()
            if ":\t" in line
        )
        ppid = int(status["PPid"])
        if status["State"].startswith("Z"):
            zombies[ppid].append(pid)
            return None
        environ = Path(base, "environ").read_bytes().split(b"\0")
        argv = Path(base, "cmdline").read_bytes().decode().split("\0")
    except (OSError, KeyError, ValueError):
        return None

    prefix = f"{TAG}=".encode()
    tag = next((e[len(prefix):].decode() for e in environ if e.startswith(prefix)), None)
    if tag is None:
        return None

    if SERVICE in argv:
        role = argv[argv.index(SERVICE) + 1]
    elif os.path.basename(argv[0]) == "nyx":
        role = "nyx"
    else:
        role = "other"

    return tag, Proc(pid, int(status["NSpid"].split()[-1]), ppid, role)


class Sampler(threading.Thread):
    """Single /proc scanner shared by all episodes."""

    def __init__(self):
        super().__init__(daemon=True)
        self.cond = threading.Condition()
        self.started = 0.0
        self.procs = {}
        self.zombies = {}
        self.overlap_since = {}
        self.overlaps = {}

    def run(self):
        while True:
            started = time.monotonic()
            zombies = defaultdict(list)
            procs = defaultdict(list)
            for entry in os.listdir("/proc"):
                if entry.isdigit() and (found := read_proc(int(entry), zombies)):
                    procs[found[0]].append(found[1])

            with self.cond:
                self.started, self.procs, self.zombies = started, procs, zombies
                self.track_overlaps(procs, started)
                self.cond.notify_all()
            time.sleep(0.1)

    def track_overlaps(self, procs, now):
        current = {}
        for tag, tagged in procs.items():
            for name in WATCHES:
                pids = [p.pid for p in tagged if p.role == name]
                if len(pids) > 1:
                    since = self.overlap_since.get((tag, name), now)
                    current[tag, name] = since
                    if now - since > MAX_OVERLAP:
                        self.overlaps.setdefault(
                            tag, f"'{name}' has multiple instances: {pids}")
        self.overlap_since = current

    def fresh(self, tag):
        """Processes and zombies-by-parent from a scan begun after this call."""
        now = time.monotonic()
        with self.cond:
            if not self.cond.wait_for(lambda: self.started > now, 30):
                raise Violation("process sampler stalled")
            return list(self.procs.get(tag, ())), self.zombies


class Reaper(threading.Thread):
    """Adopts everything nyx orphans; a pid 1 that does not reap would leave
    zombies which nyx takes for running processes."""

    def __init__(self):
        super().__init__(daemon=True)
        self.statuses = {}

    def run(self):
        while True:
            try:
                pid, status = os.waitpid(-1, 0)
                self.statuses[pid] = os.waitstatus_to_exitcode(status)
            except ChildProcessError:
                time.sleep(0.05)


def wait_until(predicate, timeout):
    deadline = time.monotonic() + timeout
    while not (result := predicate()):
        if time.monotonic() > deadline:
            return None
        time.sleep(0.05)
    return result


class Episode:
    def __init__(self, name, mode, ops, foreground, args, sampler, reaper):
        self.name, self.mode, self.ops = name, mode, ops
        self.foreground = foreground or mode == "init"
        self.nyx, self.keep = args.nyx, args.keep
        self.sampler, self.reaper = sampler, reaper
        self.dir = Path(tempfile.mkdtemp(prefix="nyx-chaos-", dir="/tmp"))
        self.tag = self.dir.name
        self.pids = self.dir / ".nyx/pid"
        self.sock = self.dir / ".nyx/nyx.sock"
        # services are started through this link to be able to break starts
        self.interpreter = self.dir / "python"
        self.interpreter.symlink_to(sys.executable)
        self.want = {}
        self.settled = {}
        self.main = self.exit_pid = None
        self.trace = []
        self.leaks = {}
        self.begin = time.monotonic()

    def note(self, text):
        self.trace.append(f"{time.monotonic() - self.begin:7.2f}  {text}")

    def leak(self, kind, detail):
        """Record a problem that does not affect the remaining episode."""
        if kind not in self.leaks:
            self.leaks[kind] = detail
            self.note(f"LEAK {kind}: {detail}")

    def write_config(self):
        def watch(name, **extra):
            return {"start": [str(self.interpreter), "-I", "-S", SERVICE, name], **extra}

        config = {
            "watches": {
                "plain": watch("plain"),
                "slow": watch("slow"),
                "stubborn": watch("stubborn", stop_timeout=2),
                "custom": watch("custom", stop=["/bin/sh", "-c", "kill $NYX_PID"]),
                "broken": {"start": ["/nonexistent/nyx-chaos"]},
            },
            "nyx": {"polling_interval": 1, "log_file": str(self.dir / "nyx.log")},
        }
        # JSON is valid YAML
        (self.dir / "config.yaml").write_text(json.dumps(config, indent=2))

    # helpers

    def procs(self):
        return self.sampler.fresh(self.tag)[0]

    def request(self, command):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(REQUEST_TIMEOUT)
            sock.connect(str(self.sock))
            sock.sendall(f"{len(command):2d}{command}".encode())
            reply = b""
            while chunk := sock.recv(4096):
                reply += chunk
        return reply.decode(errors="replace").strip("\0\n")

    def command(self, command):
        try:
            return self.request(command)
        except OSError as err:
            raise Violation(f"'{command}' failed: {err!r}") from err

    def ping(self):
        try:
            return self.request("ping") == "pong"
        except OSError:
            return False

    def pidfile(self, name):
        try:
            return int((self.pids / name).read_text() or 0)
        except FileNotFoundError:
            return 0

    # operations

    def launch(self):
        wrapper = {
            "event": [],
            # the proc connector exists in the initial network namespace only
            "poll": ["unshare", "-Urn"],
            "init": ["unshare", "-Urnpf", "--mount-proc", "--kill-child"],
        }[self.mode]
        argv = ["env", "-C", str(self.dir), *wrapper, self.nyx,
                "--local", "-C", "-c", "config.yaml"]
        if self.foreground:
            argv.append("-D")

        env = {
            **os.environ,
            TAG: self.tag,
            # LeakSanitizer needs ptrace, which containers often forbid
            "ASAN_OPTIONS": f"detect_leaks=0:log_path={self.dir}/sanitizer",
            "UBSAN_OPTIONS": f"log_path={self.dir}/sanitizer",
            "TSAN_OPTIONS": f"log_path={self.dir}/sanitizer",
        }
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        log = str(self.dir / "nyx.log")
        spawned = os.posix_spawnp("env", argv, env, file_actions=[
            (os.POSIX_SPAWN_OPEN, 0, "/dev/null", os.O_RDONLY, 0),
            (os.POSIX_SPAWN_OPEN, 1, log, flags, 0o644),
            (os.POSIX_SPAWN_DUP2, 1, 2),
        ])

        def find_main():
            pid = self.pidfile("nyx")
            return next((p for p in self.procs()
                         if p.role == "nyx" and p.inner_pid == pid), None)

        if not wait_until(self.ping, 10) or not (main := wait_until(find_main, 5)):
            raise Violation("nyx did not come up")

        self.main = main.pid
        self.exit_pid = spawned if self.mode == "init" else main.pid
        self.want = dict.fromkeys(WATCHES, True)

    def op_cmd(self, verb, watch):
        self.command(f"{verb} {watch}")
        for name in WATCHES if watch == "all" else [watch]:
            if name in self.want:
                self.want[name] = verb != "stop"
                self.settled.pop(name, None)

    def op_crash(self, watch, signame):
        for proc in self.procs():
            if proc.role == watch or (watch == "all" and proc.role in WATCHES):
                self.settled.pop(proc.role, None)
                try:
                    os.kill(proc.pid, signal.Signals[signame])
                except ProcessLookupError:
                    pass

    def op_sleep(self, seconds):
        time.sleep(seconds)

    def op_startable(self, possible):
        if possible:
            self.interpreter.symlink_to(sys.executable)
        else:
            self.interpreter.unlink()

    def op_check(self):
        """Every watch has to reach and keep its requested state."""
        deadline = time.monotonic() + CONVERGE_TIMEOUT
        good_since, good_pids = None, None

        while True:
            now = time.monotonic()
            problems, pids = self.mismatches()
            if problems or pids != good_pids:
                good_since, good_pids = (None, None) if problems else (now, pids)
            elif now - good_since >= HOLD:
                break
            if now > deadline:
                raise Violation("no convergence: " + "; ".join(problems or ["unstable pids"]))
            time.sleep(0.1)

        for name, pid in self.settled.items():
            if pids.get(name) != pid:
                raise Violation(f"'{name}' was not adopted: pid {pid} -> {pids.get(name)}")
        self.settled = pids
        self.check_zombies()

    def check_zombies(self):
        procs, zombies = self.sampler.fresh(self.tag)
        for proc in (p for p in procs if p.role == "nyx"):
            if dead := zombies.get(proc.pid):
                self.leak("zombies", f"{len(dead)} not reaped by nyx (PID {proc.pid})")

    def mismatches(self):
        status = dict(line.split(": ", 1) for line in
                      self.command("status all").splitlines() if ": " in line)
        procs = self.procs()
        problems, pids = [], {}

        for name, running in self.want.items():
            alive = [p for p in procs if p.role == name]
            state, pidfile = status.get(name), self.pidfile(name)
            if running:
                inner = alive[0].inner_pid if len(alive) == 1 else None
                ok = inner and pidfile == inner and state == f"running (PID {inner})"
                if ok:
                    pids[name] = alive[0].pid
            else:
                ok = not alive and not pidfile and state == "stopped"
            if not ok:
                problems.append(
                    f"'{name}' should be {'running' if running else 'stopped'}: status={state!r} "
                    f"pidfile={pidfile} alive={[p.inner_pid for p in alive]}")

        return problems, pids

    def op_reload(self):
        if self.command("reload") != "ok":
            raise Violation("reload failed")
        self.want = dict.fromkeys(WATCHES, True)

    def op_bounce(self, how):
        """Stop only the daemon and bring it up again."""
        self.reaper.statuses.pop(self.exit_pid, None)
        if how == "terminate":
            self.command("terminate")
        else:
            os.kill(self.main, signal.Signals[how])

        # services die with their PID 1
        if self.mode == "init":
            self.settled = {}
            self.await_exit(lambda p: True, check_code=how != "SIGKILL")
            # a container takes its state along
            shutil.rmtree(self.dir / ".nyx")
        else:
            self.await_exit(lambda p: p.role == "nyx", check_code=how != "SIGKILL")
        self.launch()

    def op_quit(self, how="quit", crash=False):
        """Stop the daemon including all services: nothing may be left."""
        self.reaper.statuses.pop(self.exit_pid, None)
        if how == "quit":
            self.command("quit")
        else:
            os.kill(self.main, signal.Signals[how])
        if crash:
            self.op_crash("all", "SIGKILL")

        self.await_exit(lambda p: True, check_code=True)

        if left := {p.name: p.read_text() for p in self.pids.iterdir()}:
            self.leak("pidfiles", left)
        if self.sock.exists():
            self.leak("socket", self.sock)

    def await_exit(self, relevant, check_code):
        left = None

        def gone():
            nonlocal left
            left = [p for p in self.procs() if relevant(p)]
            return not left

        if not wait_until(gone, SHUTDOWN_TIMEOUT):
            raise Violation(f"left processes: {left}")
        if check_code:
            code = wait_until(lambda: str(self.reaper.statuses.get(self.exit_pid, "")), 5)
            if code != "0":
                raise Violation(f"nyx exited with {code} (negative: signal)")

    # execution

    def run(self):
        errors = []
        try:
            self.write_config()
            self.note(f"launch mode={self.mode} foreground={self.foreground}")
            self.launch()
            for op, *params in self.ops:
                self.note(" ".join(map(str, [op, *params])))
                getattr(self, f"op_{op}")(*params)
                if overlap := self.sampler.overlaps.get(self.tag):
                    raise Violation(overlap)
        except (Violation, OSError) as err:
            errors.append(str(err))
        finally:
            self.cleanup()

        if reports := [r.name for r in self.dir.glob("sanitizer*")]:
            self.leak("sanitizer", reports)
        errors += [f"leaked {kind}: {detail}" for kind, detail in self.leaks.items()]

        self.note("FAIL " + "; ".join(errors) if errors else "ok")
        (self.dir / "trace.log").write_text("\n".join(self.trace) + "\n")
        if not errors and not self.keep:
            shutil.rmtree(self.dir)
        return errors

    def cleanup(self):
        def kill_all():
            procs = self.procs()
            for proc in procs:
                try:
                    os.kill(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            return not procs

        wait_until(kill_all, 10)


CHECK = ("check",)
QUIT = ("quit",)
STOP, START, RESTART = (("cmd", verb, "all") for verb in ("stop", "start", "restart"))
CRASH = ("crash", "all", "SIGKILL")

SCENARIOS = {
    "stop-start": [CHECK, STOP, CHECK, START, CHECK, QUIT],
    "restart": [CHECK, RESTART, CHECK, QUIT],
    "restart-stopped": [STOP, CHECK, RESTART, CHECK, QUIT],
    "double-start": [STOP, CHECK, START, START, CHECK, QUIT],
    "crash": [CHECK, CRASH, CHECK, ("crash", "all", "SIGSEGV"), CHECK, QUIT],
    "restart-failing-start": [CHECK, ("startable", False), RESTART, ("sleep", 3),
                              ("startable", True), CHECK, QUIT],
    "crash-then-restart": [CHECK, CRASH, RESTART, CHECK, QUIT],
    "flapping-then-stop": [CHECK, *[CRASH, ("sleep", 1.3)] * 7, STOP, CHECK, QUIT],
    "quit-on-launch": [QUIT],
    "quit-stopped": [STOP, CHECK, QUIT],
    "quit-during-start": [STOP, CHECK, START, QUIT],
    "quit-during-restart": [CHECK, RESTART, QUIT],
    "quit-during-crash": [CHECK, CRASH, QUIT],
    "crash-during-quit": [CHECK, ("quit", "quit", True)],
    "terminate-adopt": [CHECK, ("bounce", "terminate"), CHECK, QUIT],
    "sigterm-adopt": [CHECK, ("bounce", "SIGTERM"), CHECK, QUIT],
    "sigkill-adopt": [CHECK, ("bounce", "SIGKILL"), CHECK, QUIT],
    "reload-adopt": [CHECK, ("reload",), CHECK, QUIT],
    "reload-during-stop": [CHECK, STOP, ("reload",), CHECK, QUIT],
}


def random_ops(rng):
    """One command or crash per watch and round: the outcome of commands in
    rapid succession is not guaranteed, so it is not tested."""
    ops = [CHECK]
    for _ in range(4):
        for watch in rng.sample(WATCHES, len(WATCHES)):
            if rng.random() < 0.4:
                ops.append(("crash", watch, rng.choice(["SIGKILL", "SIGSEGV", "SIGTERM"])))
            else:
                ops.append(("cmd", rng.choice(["start", "stop", "restart"]), watch))
            if pause := rng.choice([0, 0.05, 0.3, 0.7]):
                ops.append(("sleep", pause))
        ops.append(CHECK)

        lifecycle = rng.choice([None, "reload", "terminate", "SIGTERM", "SIGKILL"])
        if lifecycle:
            ops += [("reload",) if lifecycle == "reload" else ("bounce", lifecycle), CHECK]

    # half of the runs quit while services are still changing
    if rng.random() < 0.5:
        ops.append(rng.choice([RESTART, CRASH]))
    ops.append(("quit", "quit", rng.random() < 0.3))
    return ops


def unavailable(mode):
    if mode == "event":
        if os.readlink("/proc/self/ns/pid") != INIT_PID_NS:
            return "not in the initial pid namespace"
        try:
            with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR) as sock:
                sock.bind((0, CN_IDX_PROC))
        except OSError as err:
            return f"no proc connector: {err}"
        return None

    pid = os.posix_spawnp("unshare", ["unshare", "-Urnpf", "--mount-proc", "true"], os.environ)
    if os.waitpid(pid, 0)[1] != 0:
        return "user namespaces are not permitted"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nyx", default=str(HERE.parent.parent / "nyx"))
    parser.add_argument("--mode", action="append", choices=MODES,
                        help="repeatable, default: all available")
    parser.add_argument("--only", default="", help="regex on episode names")
    parser.add_argument("--random", type=int, default=4, metavar="N",
                        help="random episodes per mode")
    parser.add_argument("--seed", type=int, default=random.randrange(10**6))
    parser.add_argument("--jobs", type=int, default=6 * (os.cpu_count() or 1))
    parser.add_argument("--keep", action="store_true", help="keep directories of passed episodes")
    args = parser.parse_args()
    args.nyx = os.path.abspath(args.nyx)
    if not os.access(args.nyx, os.X_OK):
        parser.error(f"{args.nyx} is not executable - run 'make' first")

    modes = []
    for mode in args.mode or MODES:
        if not (reason := unavailable(mode)):
            modes.append(mode)
        elif args.mode:
            parser.error(f"mode '{mode}' is unavailable: {reason}")
        else:
            print(f"SKIP  mode '{mode}': {reason}")

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        sys.exit("prctl(PR_SET_CHILD_SUBREAPER) failed")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    sampler, reaper = Sampler(), Reaper()
    sampler.start()
    reaper.start()

    plan = []
    for seed in range(args.seed, args.seed + args.random):
        rng = random.Random(seed)
        plan.append((f"random-{seed}", random_ops(rng), rng.random() < 0.5))
    # after the longer random episodes to keep all jobs busy until the end
    plan += [(name, ops, True) for name, ops in SCENARIOS.items()]

    episodes = [Episode(name, mode, ops, foreground, args, sampler, reaper)
                for name, ops, foreground in plan if re.search(args.only, name)
                for mode in modes]
    if not episodes:
        sys.exit("nothing to run")

    print(f"{len(episodes)} episodes, {args.jobs} jobs, seed {args.seed}", flush=True)
    failed = 0
    with ThreadPoolExecutor(args.jobs) as pool:
        # running episodes still clean up after themselves on Ctrl-C
        signal.signal(signal.SIGINT, lambda *_: pool.shutdown(wait=False, cancel_futures=True))
        futures = {pool.submit(e.run): e for e in episodes}
        for future in as_completed(futures):
            if future.cancelled():
                failed += 1
                continue
            episode, errors = futures[future], future.result()
            print(f"{'FAIL' if errors else 'ok  '}  {episode.mode:5}  {episode.name}", flush=True)
            if errors:
                failed += 1
                seed = re.fullmatch(r"random-(\d+)", episode.name)
                extra = f" --seed {seed[1]} --random 1" if seed else ""
                for error in errors:
                    print(f"      {error}")
                print(f"      see {episode.dir}/{{trace,nyx}}.log\n"
                      f"      rerun: {sys.argv[0]} --mode {episode.mode} "
                      f"--only '^{episode.name}$'{extra}", flush=True)

    print(f"{len(episodes) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
