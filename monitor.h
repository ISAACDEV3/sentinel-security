#ifndef MONITOR_H
#define MONITOR_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <signal.h>

/* ─── Alert Levels ─────────────────────────────────────────── */
typedef enum {
    LEVEL_LOW    = 0,
    LEVEL_MEDIUM = 1,
    LEVEL_HIGH   = 2
} AlertLevel;

/* ─── System Snapshot ───────────────────────────────────────── */
typedef struct {
    double   cpu_usage;
    double   mem_usage_percent;
    long     mem_total_kb;
    long     mem_available_kb;
    int      process_count;
} SystemStats;

/* ─── File Watch Entry ──────────────────────────────────────── */
typedef struct {
    char         path[256];
    time_t       last_mtime;
    unsigned long checksum;          /* simple XOR byte checksum */
    int          exists;
} WatchedFile;

/* ─── Config ────────────────────────────────────────────────── */
typedef struct {
    double  max_cpu;
    double  max_mem;
    char    watch_process[64];
    int     scan_interval;           /* seconds */
    char    log_path[256];
} Config;

/* ─── Public API ────────────────────────────────────────────── */
int    monitor_init(const char *config_path);
void   monitor_run(void);
void   monitor_cleanup(void);

SystemStats get_system_stats(void);
int    scan_processes(const char *target_name);

void   trigger_alert(AlertLevel level, const char *msg);
void   log_alert(AlertLevel level, const char *msg);

int    watch_file_init(WatchedFile *wf, const char *path);
int    watch_file_check(WatchedFile *wf);

const char *level_str(AlertLevel level);
const char *level_color(AlertLevel level);

extern Config g_config;

#endif /* MONITOR_H */
