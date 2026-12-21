/* Copyright 2014-2019 Gregor Uhlenheuer
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define _GNU_SOURCE

#include "config.h"
#include "connector.h"
#include "command.h"
#include "def.h"
#include "forker.h"
#include "fs.h"
#include "log.h"
#include "nyx.h"
#include "process.h"
#include "state.h"
#include "watch.h"
#include "utils.h"

#ifdef USE_PLUGINS
#include "plugins.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef OSX
#include <sys/eventfd.h>
#endif

/**
 * @brief State destroy callback function
 * @param state state to destroy
 */
static void
_state_destroy(void *state)
{
    state_destroy((state_t *)state);
}

/**
 * @brief Print the usage information
 * @param out stream to write the usage information into
 */
void
print_usage(FILE *out)
{
    fputs("Usage: nyx -c <file> [options]\n"
          "       nyx --run <executable>\n"
          "       nyx <command>\n"
          "\n"
          "Available commands:\n", out);

    print_commands(out);
}

/**
 * @brief Print help information to STDOUT
 */
void
print_help(void)
{
    print_usage(stdout);
    puts("\n"
         "Options:\n"
         "   -c  --config <file>    (path to configuration file)\n"
         "   -D  --no-daemon        (do not daemonize)\n"
         "       --run <executable> (specify an ad-hoc executable watch)\n"
         "       --local            (run in the current directory)\n"
         "       --socket <file>    (domain socket location - default: /tmp/nyx.sock)\n"
         "   -p  --passive          (don't automatically start services)\n"
         "   -s  --syslog           (log into syslog)\n"
         "   -q  --quiet            (output error messages only)\n"
         "   -C  --no-color         (no terminal coloring)\n"
         "   -V  --version          (version information)\n"
         "   -h  --help             (print this help)\n"
         "\n"
         "Configuration:\n"
#ifdef USE_PLUGINS
         "   plugin support: yes\n"
#else
         "   plugin support: no\n"
#endif
#ifdef USE_SSL
         "   SSL support:    yes"
#else
         "   SSL support:    no"
#endif
         );
    exit(EXIT_SUCCESS);
}

static const struct option long_options[] =
{
    { .name = "help",      .has_arg = 0, .flag = NULL, .val = 'h'},
    { .name = "config",    .has_arg = 1, .flag = NULL, .val = 'c'},
    { .name = "run",       .has_arg = 1, .flag = NULL, .val = 'r'},
    { .name = "no-color",  .has_arg = 0, .flag = NULL, .val = 'C'},
    { .name = "no-daemon", .has_arg = 0, .flag = NULL, .val = 'D'},
    { .name = "quiet",     .has_arg = 0, .flag = NULL, .val = 'q'},
    { .name = "syslog",    .has_arg = 0, .flag = NULL, .val = 's'},
    { .name = "local",     .has_arg = 0, .flag = NULL, .val = 'l'},
    { .name = "socket",    .has_arg = 1, .flag = NULL, .val = 'S'},
    { .name = "passive",   .has_arg = 0, .flag = NULL, .val = 'p'},
    { .name = "version",   .has_arg = 0, .flag = NULL, .val = 'V'},
    { NULL, 0, NULL, 0 }
};

static void
handle_sigpipe(UNUSED int32_t signum)
{
}

/**
 * @brief Callback to receive child termination signals
 * @param signum signal number
 */
static void
handle_child_stop(UNUSED int32_t signum)
{
    int32_t last_errno = errno;

    /* wait for all child processes */
    while (waitpid(-1, NULL, WNOHANG) > 0)
    {
        /* do nothing */
    }

    errno = last_errno;
}

static volatile sig_atomic_t termination_signal = 0;
static void (*loop_terminate_handler)(int32_t) = NULL;

static void
handle_termination(int32_t signum)
{
    termination_signal = signum;
    loop_terminate_handler(signum);
}

static void
termination_signals(sigset_t *set)
{
    sigemptyset(set);
    sigaddset(set, SIGTERM);
    sigaddset(set, SIGINT);
}

/* threads inherit the mask, so termination signals only ever reach the
 * main loop while it waits with termination_wait_mask() */
static void
block_termination_signals(void)
{
    sigset_t set;
    termination_signals(&set);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
}

void
termination_wait_mask(sigset_t *mask)
{
    pthread_sigmask(SIG_SETMASK, NULL, mask);
    sigdelset(mask, SIGTERM);
    sigdelset(mask, SIGINT);
}

static bool
termination_signaled(void)
{
    return termination_signal != 0;
}

/**
 * @brief Setup the main program signal handlers
 * @param nyx               nyx instance
 * @param terminate_handler program termination handler callback
 */
void
setup_signals(UNUSED nyx_t *nyx, void (*terminate_handler)(int32_t))
{
    log_debug("Setting up signals");

    loop_terminate_handler = terminate_handler;

    struct sigaction action =
    {
        .sa_flags = SA_NOCLDSTOP | SA_RESTART,
        .sa_handler = handle_termination
    };

    sigfillset(&action.sa_mask);

    /* register handler for termination:
     * SIGTERM and SIGINT */
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);

    /* register SIGPIPE handler */
    action.sa_handler = handle_sigpipe;
    sigaction(SIGPIPE, &action, NULL);

    /* register SIGCHLD handler (if in init-mode) */
    if (nyx->is_init)
    {
        action.sa_handler = handle_child_stop;
        sigaction(SIGCHLD, &action, NULL);
    }

    nyx->terminate_handler = terminate_handler;
}

/**
 * @brief Determine whether a nyx instance is currently running
 * @param nyx nyx instance
 * @return pid of the running nyx instance or 0
 */
static pid_t
is_nyx_running(nyx_t *nyx)
{
    pid_t nyx_pid = determine_pid("nyx", nyx);

    /* there is no nyx pid at all */
    if (nyx_pid < 1)
        return 0;

    if (check_process_running(nyx_pid))
        return nyx_pid;

    return 0;
}

/**
 * @brief Daemonize the running nyx instance
 * @param nyx nyx instance
 * @return 1 on success, 0 otherwise
 */
static bool
daemonize(nyx_t *nyx)
{
    pid_t pid = fork();

    if (pid == -1)
    {
        log_perror("nyx: fork");
        return false;
    }

    /* child process */
    if (pid == 0)
    {
        if (setsid() == -1)
        {
            log_perror("nyx: setsid");
            return false;
        }

        const char *log_file = nyx->options.log_file
            ? nyx->options.log_file
            : NYX_DEFAULT_LOG_FILE;

        /* reopen file descriptors */

        close(STDIN_FILENO);
        if (open("/dev/null", O_RDONLY) == -1)
            log_critical_perror("nyx: open");

        /* try to use /var/log/nyx.log otherwise /dev/null */
        close(STDOUT_FILENO);
        if (nyx->options.syslog ||
                open(log_file,
                    O_WRONLY | O_APPEND | O_CREAT,
                    S_IRUSR | S_IWUSR |
                    S_IRGRP | S_IWGRP |
                    S_IROTH | S_IWOTH) == -1)
        {
            if (open("/dev/null", O_WRONLY) == -1)
                log_critical_perror("nyx: open");
        }

        close(STDERR_FILENO);
        if (open("/dev/null", O_RDWR) == -1)
            log_critical_perror("nyx: open");

        /* refresh to new daemon pid */
        nyx->pid = getpid();
    }
    else
    {
        if (!write_pid(pid, "nyx", nyx))
            log_warn("Failed to persist PID (%d) of running nyx instance", pid);

        /* let's delay program termination for a bit (250 ms):
         *
         * this is not necessary but adjusts for the minor delay the
         * forked process needs to initialize all configured watches
         *
         * this enables for a much nicer user experience if you want to
         * immediately chain multiple nyx commands right after startup
         * like 'nyx -c cfg.yaml && nyx start x && nyx stop y && ...' */
        usleep(250000);

        log_info("Daemonized nyx on PID %d", pid);
        exit(EXIT_SUCCESS);
    }

    return true;
}

static void
init_event_interface(nyx_t *nyx)
{
#ifndef OSX
    /* connector and main loop both wait on it: each read takes one
     * wakeup instead of draining the whole count */
    nyx->event = eventfd(0, EFD_SEMAPHORE);

    if (nyx->event > 0)
        return;

    log_perror("nyx: eventfd");
#endif

    /* OSX does not support the eventfd interface
     * that's why we are going to use pipes in that case */
    if (pipe(nyx->event_pipe) == -1)
        log_perror("nyx: pipe");
    else
    {
        log_debug("Opened event pipe on (read %d, write %d)",
                nyx->event_pipe[0], nyx->event_pipe[1]);
    }
}

/**
 * @brief Daemon mode initialization
 * @param nyx nyx instance
 * @return true on success, false otherwise
 */
static nyx_error_e
initialize_daemon(nyx_t *nyx)
{
    pid_t pid = 0;

    /* set default options */
    nyx->options.def_start_timeout = 5;
    nyx->options.def_stop_timeout = 5;
    nyx->options.polling_interval = 5;
    nyx->options.check_interval = 30;
    nyx->options.startup_delay = 30;
    nyx->options.history_size = 20;
    nyx->options.http_port = 0;

    nyx->pid_dir = nyx->options.local_mode
        ? determine_local_pid_dir(nyx->nyx_dir)
        : determine_pid_dir();

    if (nyx->pid_dir == NULL)
        return NYX_NO_PID_DIR;

    nyx->pid = getpid();
    nyx->is_init = nyx->pid == 1;

    /* try to check if a nyx instance is already running */
    if ((pid = is_nyx_running(nyx)) > 0)
    {
        log_error("nyx instance appears to be running on PID %d - PID folder '%s'",
                  pid, nyx->pid_dir);
        return NYX_INSTANCE_RUNNING;
    }

    if (nyx->watches == NULL)
        nyx->watches = hash_new(_watch_destroy);

    nyx->states = list_new(_state_destroy);
    nyx->state_map = hash_new(NULL);

    /* parse config (if specified) */
    if (nyx->options.config_file && !parse_config(nyx, false))
        return NYX_INVALID_CONFIG;

    /* print information about local-mode so the user won't
     * be surprised about what that implies */
    if (nyx->options.local_mode)
    {
        log_info("running in local-mode - every directory will be evaluated "
                 "relative to the current directory '%s'", nyx->nyx_dir);
    }

    /* nyx should run as a daemon process */
    if (!nyx->is_init && !nyx->options.no_daemon)
    {
        if (!daemonize(nyx))
        {
            log_error("Failed to daemonize nyx");
            return NYX_FAILED_DAEMONIZE;
        }
    }
    /* otherwise in the foreground */
    else
    {
        if (!write_pid(nyx->pid, "nyx", nyx))
        {
            log_warn("Failed to persist PID (%d) of running nyx instance",
                    nyx->pid);
        }
    }

    /* start the forker thread as soon as possible */
    nyx->forker_pipe = forker_init(nyx);
    if (nyx->forker_pipe < 1)
    {
        log_error("Failed to initialize forker thread");
        return NYX_FAILED_DAEMONIZE;
    }

    /* initialize eventfd with an initial value of '0' */
    init_event_interface(nyx);

    block_termination_signals();

    /* start connector */
    nyx->connector_thread = xcalloc1(sizeof(pthread_t));

    int32_t err = pthread_create(nyx->connector_thread, NULL, connector_start, nyx);

    if (err)
    {
        log_error("nyx: pthread_create: %s", strerror(err));
        log_error("Failed to initialize connector thread");

        free(nyx->connector_thread);
        nyx->connector_thread = NULL;
    }

#ifdef USE_PLUGINS
    /* load plugins if enabled */
    nyx->plugins = discover_plugins(nyx->options.plugins,
            nyx->options.plugin_config);
#endif

    return NYX_SUCCESS;
}

/**
 * @brief Main program initialization
 * @param argc number of program arguments
 * @param args command line arguments
 * @return nyx instance
 */
nyx_t *
nyx_initialize(int32_t argc, char **args, nyx_error_e *error)
{
    int32_t arg = 0;
    const char **adhoc_watch = NULL;
    const char *socket_file = NULL;

    nyx_t *nyx = calloc(1, sizeof(nyx_t));

    if (nyx == NULL)
    {
        perror("nyx: calloc");
        exit(EXIT_FAILURE);
    }

    /* parse command line arguments */
    while ((arg = getopt_long(argc, args, "hqsCDVpc:", long_options, NULL)) != -1)
    {
        switch (arg)
        {
            case 'q':
                nyx->options.quiet = true;
                break;
            case 's':
                nyx->options.syslog = true;
                break;
            case 'C':
                nyx->options.no_color = true;
                break;
            case 'D':
                nyx->options.no_daemon = true;
                break;
            case 'l':
                nyx->options.local_mode = true;
                break;
            case 'p':
                nyx->options.passive_mode = true;
                break;
            case 'c':
                nyx->options.config_file = optarg;
                break;
            case 'S':
                socket_file = optarg;
                break;
            case 'r':
                adhoc_watch = split_string_whitespace(optarg);
                break;
            case 'V':
                puts("nyx " NYX_VERSION);
                free(nyx);
                exit(EXIT_SUCCESS);
                break;
            case 'h':
                free(nyx);
                print_help();
                break;
            case '?':
                free(nyx);
                exit(EXIT_FAILURE);
                break;
        }
    }

    /* if a config file is given this has to be a daemon */
    nyx->is_daemon = nyx->options.config_file && *nyx->options.config_file;

    /* initialize logging */
    log_init(nyx);

    nyx->nyx_dir = get_current_dir();

    /* determine nyx socket file location */
    nyx->socket_path = nyx->options.local_mode
        ? local_socket_path(nyx->nyx_dir)
        : strdup(socket_file != NULL ? socket_file : NYX_SOCKET_ADDR);

    /* either config file or adhoc watch, not both */
    if (adhoc_watch)
    {
        if (nyx->is_daemon)
        {
            log_error("You must not specify a config file and an adhoc watch");
            *error = NYX_INVALID_USAGE;
            free(nyx);
            return NULL;
        }

#ifndef NDEBUG
        log_debug("Specified adhoc watch to use:");

        const char **value = adhoc_watch;
        while (*value)
        {
            log_debug("  '%s'", *value);
            value++;
        }
#endif
        nyx->is_daemon = true;
    }

    /* globally ignore SIGUSR1 */
    signal(SIGUSR1, SIG_IGN);

    if (nyx->is_daemon)
    {
        /* add adhoc watch if specified */
        if (adhoc_watch)
        {
            const char *adhoc_name = strdup("__run__");
            watch_t *adhoc = watch_new(adhoc_name);
            adhoc->start = adhoc_watch;

            nyx->watches = hash_new(_watch_destroy);
            hash_add(nyx->watches, adhoc_name, adhoc);
        }

        if ((*error = initialize_daemon(nyx)) != NYX_SUCCESS)
        {
            nyx_destroy(nyx);
            return NULL;
        }
    }
    else
    {
        /* parse remaining arguments in non-daemon mode only */
        if (optind < argc)
        {
            nyx->options.commands = xcalloc(argc-optind+1, sizeof(char *));

            for (int32_t j = 0, i = optind; i < argc; i++, j++)
            {
                nyx->options.commands[j] = args[i];
            }
        }
    }

    return nyx;
}

/**
 * @brief Callback to any proc system event
 * @param event event type
 * @param proc  proc system instance
 * @param data  nyx instance
 * @return false if no further events should be handled, true otherwise
 */
static bool
handle_proc_event(proc_event_e event, proc_stat_t *proc, void *data)
{
    nyx_t *nyx = data;
    hash_t *states = nyx->state_map;

    log_debug("Got process event %d of process '%s'", event, proc->name);

    state_t *state = hash_get(states, proc->name);

    if (state != NULL)
    {
        /* port and HTTP check should only be taken into account
         * if the state is running at least for some time */
        if (event == PROC_HTTP_CHECK_FAILED || event == PROC_PORT_NOT_OPEN)
        {
            if (state->history == NULL || state->history->count < 1)
                return true;

            time_t now = time(NULL);
            timestack_elem_t *newest = &state->history->elements[0];
            double last_state_ago = difftime(now, newest->time);

            uint32_t startup_delay = state->watch->startup_delay;

            if (last_state_ago < startup_delay)
            {
                log_debug("Ignoring process event %d of process '%s' "
                    "because the latest state change was just %.2fs ago",
                    event, proc->name, last_state_ago);

                return true;
            }

            /* if the watch's state is STOPPED there is not need to
             * interfere with proc check reactions */
            if (newest->value == STATE_STOPPED)
            {
                log_debug("Ignoring process event %d of process '%s' "
                    "because the latest state is stopped anyways",
                    event, proc->name);

                return true;
            }
        }

        set_state(state, STATE_RESTARTING);
        return false;
    }

    return true;
}

/**
 * @brief Proc system initialization
 * @param nyx nyx instance
 * @return 1 on success, 0 otherwise
 */
static bool
nyx_proc_initialize(nyx_t *nyx)
{
    /* try to initialize proc watch/thread */
    nyx->proc = nyx_proc_init(nyx->pid);

    if (nyx->proc != NULL)
    {
        nyx->proc->event_handler = handle_proc_event;

        nyx->proc_thread = xcalloc1(sizeof(pthread_t));

        int32_t err = pthread_create(nyx->proc_thread, NULL, nyx_proc_start, nyx);

        if (err)
        {
            log_error("nyx: pthread_create: %s", strerror(err));
            log_error("Failed to initialize proc watch - unable to monitor process' statistics");

            free(nyx->proc_thread);
            nyx->proc_thread = NULL;

            free(nyx->proc);
            nyx->proc = NULL;
        }
    }

    return nyx->proc != NULL;
}

static bool
proc_required(nyx_t *nyx)
{
    bool required = false;
    const char *key = NULL;
    void *data = NULL;
    hash_iter_t *iter = hash_iter_start(nyx->watches);

    while (hash_iter(iter, &key, &data))
    {
        watch_t *watch = data;

        if (watch->max_cpu > 0 ||
            watch->max_memory > 0 ||
            watch->port_check != NULL ||
            watch->http_check != NULL)
        {
            required = true;
            break;
        }
    }

    free(iter);

    return required;
}

/**
 * @brief Initialize watches
 * @param nyx nyx instance
 * @return 'true' on success, 'false' otherwise
 */
bool
nyx_watches_init(nyx_t *nyx)
{
    int32_t rc = 1, init = 0;
    const char *key = NULL;
    void *data = NULL;
    hash_iter_t *iter = hash_iter_start(nyx->watches);

    /* initialize proc system if necessary */
    if (proc_required(nyx))
    {
        if (nyx_proc_initialize(nyx))
        {
            log_debug("Initialized proc system for at least one watch");
        }
    }
    else
    {
        log_debug("No watch requiring proc system - skip initialization");
    }

    while (hash_iter(iter, &key, &data))
    {
        state_t *state = NULL;
        watch_t *watch = data;

        log_debug("Initialize watch '%s'", watch->name);

        /* create new state instance */
        state = state_new(watch, nyx);
        list_add(nyx->states, state);
        hash_add(nyx->state_map, watch->name, state);

        /* start a new thread for each state */
        state->thread = xcalloc(1, sizeof(pthread_t));

        /* create with default thread attributes */
        rc = pthread_create(state->thread, NULL, state_loop_start, state);
        if (rc != 0)
            log_critical("Failed to create thread: %s", strerror(rc));

        init++;
    }

    free(iter);

    return init > 0;
}

/**
 * @brief Fire a signal using the eventfd interface
 * @param signum signal to send
 * @param nyx    nyx instance
 * @return 'true' on success, 'false' otherwise
 */
bool
signal_eventfd(uint64_t signum, nyx_t *nyx)
{
    ssize_t rc = 0;

    /* no event interface -> use pipes instead */
    if (nyx->event < 1)
    {
        /* no pipes opened as well */
        if (!nyx->event_pipe[1])
            return false;

        rc = write(nyx->event_pipe[1], &signum, sizeof(signum));
    }
    else
    {
        rc = write(nyx->event, &signum, sizeof(signum));
    }

    if (rc == -1)
    {
        log_perror("nyx: write");
        return false;
    }

    return true;
}

static void
shutdown_proc(nyx_t *nyx)
{
    /* tear down proc watch (if running) */
    if (nyx->proc_thread)
    {
        nyx_proc_terminate();
        pthread_kill(*nyx->proc_thread, SIGUSR1);
        pthread_join(*nyx->proc_thread, NULL);

        free(nyx->proc_thread);
        nyx->proc_thread = NULL;
    }

    if (nyx->proc)
    {
        nyx_proc_destroy(nyx->proc);
        nyx->proc = NULL;
    }
}

static void
state_push_quit(UNUSED uint64_t idx, void *data)
{
    state_t *state = data;

    if (state)
        set_state_command(state, STATE_QUIT);
}

void
nyx_stop_states(nyx_t *nyx)
{
    if (!nyx->states)
        return;

    list_node_t *node = nyx->states->head;

    while (node)
    {
        set_state_command(node->data, STATE_STOPPING);
        node = node->next;
    }
}

void
clear_watches(nyx_t *nyx)
{
    /* these are the watches and states we are about to destroy */
    hash_t *state_map = nyx->state_map;
    hash_t *watches = nyx->watches;
    list_t *states = nyx->states;

    /* nyx's internal structures are immediately reset
     * so that the poll or event loops don't work on
     * old state that is about to be cleared any moment
     *
     * this is especially important because the state destruction
     * might take a while to complete due to the
     * graceful state thread termination */
    nyx->state_map = NULL;
    nyx->watches = NULL;
    nyx->states = NULL;

    /* at first we will push the QUIT signal to all states
     * so all states can start shutdown procedure concurrently */
    if (states)
        list_foreach(states, state_push_quit);

    if (state_map)
        hash_destroy(state_map);

    if (states)
        list_destroy(states);

    if (watches)
        hash_destroy(watches);
}

#ifdef USE_PLUGINS
static void
destroy_plugins(nyx_t *nyx)
{
    if (nyx->plugins)
    {
        log_debug("Shutdown plugins");

        plugin_repository_destroy(nyx->plugins);
        nyx->plugins = NULL;
    }

    if (nyx->options.plugins)
    {
        free((void *)nyx->options.plugins);
        nyx->options.plugins = NULL;
    }

    if (nyx->options.plugin_config)
    {
        hash_destroy(nyx->options.plugin_config);
        nyx->options.plugin_config = NULL;
    }
}
#else
static void
destroy_plugins(UNUSED nyx_t *unused) { }
#endif

void
destroy_options(nyx_t *nyx)
{
    if (nyx->options.log_file)
    {
        free((void *)nyx->options.log_file);
        nyx->options.log_file = NULL;
    }
}

/**
 * @brief Reload the current nyx instance configuration
 * @param nyx nyx instance to reload
 * @return true on success; false otherwise
 */
bool
nyx_reload(nyx_t *nyx)
{
    log_info("Start reloading nyx");

    destroy_plugins(nyx);
    shutdown_proc(nyx);
    clear_watches(nyx);
    destroy_options(nyx);

    nyx->watches = hash_new(_watch_destroy);
    nyx->states = list_new(_state_destroy);
    nyx->state_map = hash_new(NULL);

    if (parse_config(nyx, false))
    {
        /* at this point we have to notify the forker thread
         * to reload its config as well otherwise it will still
         * launch the watches with its old run config */

        fork_info_t *reload_info = forker_reload();

        if (write(nyx->forker_pipe, reload_info, sizeof(fork_info_t)) == -1)
            log_perror("nyx: write");

        free(reload_info);

        if (nyx_watches_init(nyx))
        {
#ifdef USE_PLUGINS
            /* load plugins if enabled */
            nyx->plugins = discover_plugins(nyx->options.plugins,
                    nyx->options.plugin_config);
#endif

            log_info("Successfully reloaded nyx");
            return true;
        }
    }

    log_warn("Failed to reload nyx");

    return false;
}

/**
 * @brief Destroy the nyx instance and all attached resources
 * @param nyx nyx instance to destroy
 */
void
nyx_destroy(nyx_t *nyx)
{
    if (nyx == NULL)
        return;

    /* signal termination via eventfd (if existing) */
    bool signal_sent = signal_eventfd(4, nyx);

    /* tear down connector first */
    if (nyx->connector_thread)
    {
        pthread_t connector = *nyx->connector_thread;

        /* signal for termination failed
         * -> we have to force exit */
        if (!signal_sent)
            pthread_cancel(connector);

        pthread_join(connector, NULL);

        free(nyx->connector_thread);
        nyx->connector_thread = NULL;
    }

    /* as PID 1 our exit kills all remaining processes without a graceful
     * stop; only now no reload can replace the states anymore */
    if (nyx->is_init && termination_signaled())
        nyx_stop_states(nyx);

    shutdown_proc(nyx);

    clear_watches(nyx);

    /* state threads send start/stop requests until they are joined */
    if (nyx->forker_pipe)
        close(nyx->forker_pipe);

    destroy_plugins(nyx);

    if (nyx->options.commands)
    {
        free(nyx->options.commands);
        nyx->options.commands = NULL;
    }

    destroy_options(nyx);

    if (nyx->event > 0)
        close(nyx->event);
    else
    {
        /* close pipes if no eventfd exists */
        close(nyx->event_pipe[0]);
        close(nyx->event_pipe[1]);
    }

    /* the pidfile may belong to another running instance */
    if (nyx->is_daemon && nyx->pid_dir && nyx->pid > 0 &&
            determine_pid("nyx", nyx) == nyx->pid)
        clear_pid("nyx", nyx);

    if (nyx->pid_dir)
    {
        free((void *)nyx->pid_dir);
        nyx->pid_dir = NULL;
    }

    if (nyx->nyx_dir)
    {
        free((void *)nyx->nyx_dir);
        nyx->nyx_dir = NULL;
    }

    if (nyx->socket_path)
    {
        free((void *)nyx->socket_path);
        nyx->socket_path = NULL;
    }

    free(nyx);
}

/* vim: set et sw=4 sts=4 tw=80: */
