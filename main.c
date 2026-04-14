/*
 * main.c — Sentinel Security Simulator
 * Entry point: initialises subsystems, runs the monitoring loop.
 *
 * Usage:  ./sentinel [config.conf]
 */

#include "../include/monitor.h"
#include "../include/detect.h"
#include <signal.h>

/* Forward declaration from response.c */
void response_kill_process(const char *name);
void response_warn_banner(const char *reason);

/* ─── Graceful shutdown on Ctrl+C ───────────────────────────── */
static volatile int running = 1;
static void handle_sigint(int sig) { (void)sig; running = 0; }

/* ─── Watched files table ────────────────────────────────────── */
#define MAX_WATCHED 8
static WatchedFile watched_files[MAX_WATCHED];
static int         watched_count = 0;

static void init_watched_files(void) {
    const char *paths[] = {
        "/etc/passwd",
        "/etc/shadow",
        "/etc/hosts",
        "/etc/crontab",
    };
    int n = sizeof(paths) / sizeof(paths[0]);
    for (int i = 0; i < n && watched_count < MAX_WATCHED; i++) {
        if (watch_file_init(&watched_files[watched_count], paths[i])) {
            printf("\033[1;34m[FIM] Watching: %s\033[0m\n", paths[i]);
            watched_count++;
        } else {
            printf("\033[0;33m[FIM] Skipping (not accessible): %s\033[0m\n", paths[i]);
        }
    }
    printf("\n");
}

static void check_watched_files(void) {
    for (int i = 0; i < watched_count; i++) {
        if (watch_file_check(&watched_files[i])) {
            char msg[300];
            snprintf(msg, sizeof(msg),
                     "File integrity violation: '%s' was modified",
                     watched_files[i].path);
            trigger_alert(LEVEL_HIGH, msg);
            response_warn_banner(msg);
        }
    }
}

/* ─── Print stats dashboard line ────────────────────────────── */
static void print_stats(const SystemStats *s, int cycle) {
    const char *cpu_color =
        s->cpu_usage >= g_config.max_cpu          ? "\033[1;31m" :
        s->cpu_usage >= g_config.max_cpu * 0.75   ? "\033[1;33m" : "\033[1;32m";

    const char *mem_color =
        s->mem_usage_percent >= g_config.max_mem        ? "\033[1;31m" :
        s->mem_usage_percent >= g_config.max_mem * 0.75 ? "\033[1;33m" : "\033[1;32m";

    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char ts[20];
    strftime(ts, sizeof(ts), "%H:%M:%S", t);

    printf("\033[1;36m[%s] Cycle #%d\033[0m  "
           "CPU: %s%.1f%%\033[0m  "
           "MEM: %s%.1f%%\033[0m  "
           "PROCS: %d\n",
           ts, cycle,
           cpu_color, s->cpu_usage,
           mem_color,  s->mem_usage_percent,
           s->process_count);
}

/* ─── Main ───────────────────────────────────────────────────── */
int main(int argc, char *argv[]) {
    const char *config_path = (argc > 1) ? argv[1] : "config.conf";

    signal(SIGINT, handle_sigint);

    /* 1. Init subsystems */
    monitor_init(config_path);
    detect_init();
    init_watched_files();

    /* 2. Monitoring loop */
    int cycle = 0;
    while (running) {
        cycle++;

        /* Collect stats */
        SystemStats stats = get_system_stats();
        print_stats(&stats, cycle);

        /* Run detection rules */
        int threat_count = detect_threats(&stats);

        /* File integrity monitoring */
        check_watched_files();

        /* Automated response: if watched process detected, try to kill */
        if (g_config.watch_process[0] != '\0' &&
            scan_processes(g_config.watch_process)) {
            response_kill_process(g_config.watch_process);
        }

        /* Summary line if threats found */
        if (threat_count > 0) {
            printf("\033[1;31m    └─ %d threat(s) detected this cycle\033[0m\n",
                   threat_count);
        } else {
            printf("\033[1;32m    └─ System nominal\033[0m\n");
        }

        sleep(g_config.scan_interval);
    }

    /* 3. Cleanup */
    monitor_cleanup();
    return 0;
}
