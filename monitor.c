/*
 * monitor.c — system stats collection, alerting, file integrity, config loader
 * Sentinel Security Simulator
 */

#include "../include/monitor.h"
#include <errno.h>

/* ─── Global Config (default values) ───────────────────────── */
Config g_config = {
    .max_cpu       = 85.0,
    .max_mem       = 85.0,
    .watch_process = "unknown",
    .scan_interval = 2,
    .log_path      = "logs/alerts.log"
};

/* ─── ANSI Colors ───────────────────────────────────────────── */
const char *level_str(AlertLevel level) {
    switch (level) {
        case LEVEL_LOW:    return "LOW";
        case LEVEL_MEDIUM: return "MEDIUM";
        case LEVEL_HIGH:   return "HIGH";
        default:           return "UNKNOWN";
    }
}

const char *level_color(AlertLevel level) {
    switch (level) {
        case LEVEL_LOW:    return "\033[1;32m";   /* green  */
        case LEVEL_MEDIUM: return "\033[1;33m";   /* yellow */
        case LEVEL_HIGH:   return "\033[1;31m";   /* red    */
        default:           return "\033[0m";
    }
}

/* ─── Alert: print + log ────────────────────────────────────── */
void trigger_alert(AlertLevel level, const char *msg) {
    const char *color = level_color(level);
    const char *reset = "\033[0m";

    printf("%s[%s] %s%s\n", color, level_str(level), msg, reset);
    fflush(stdout);

    log_alert(level, msg);
}

void log_alert(AlertLevel level, const char *msg) {
    FILE *fp = fopen(g_config.log_path, "a");
    if (!fp) {
        /* try to create logs/ dir if missing */
        system("mkdir -p logs");
        fp = fopen(g_config.log_path, "a");
    }
    if (!fp) return;

    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", t);

    fprintf(fp, "[%s] [%s] %s\n", ts, level_str(level), msg);
    fclose(fp);
}

/* ─── CPU Usage (Linux /proc/stat) ──────────────────────────── */
static double read_cpu_usage(void) {
    static long long prev_idle = 0, prev_total = 0;

    FILE *fp = fopen("/proc/stat", "r");
    if (!fp) return 0.0;

    long long user, nice, sys, idle, iowait, irq, softirq, steal;
    fscanf(fp, "cpu %lld %lld %lld %lld %lld %lld %lld %lld",
           &user, &nice, &sys, &idle, &iowait, &irq, &softirq, &steal);
    fclose(fp);

    long long total = user + nice + sys + idle + iowait + irq + softirq + steal;
    long long diff_idle  = idle  - prev_idle;
    long long diff_total = total - prev_total;

    double usage = 0.0;
    if (diff_total > 0)
        usage = 100.0 * (1.0 - (double)diff_idle / (double)diff_total);

    prev_idle  = idle;
    prev_total = total;
    return usage;
}

/* ─── Memory Usage (Linux /proc/meminfo) ────────────────────── */
static void read_mem_usage(long *total_kb, long *avail_kb) {
    FILE *fp = fopen("/proc/meminfo", "r");
    if (!fp) { *total_kb = 1; *avail_kb = 1; return; }

    *total_kb = 1; *avail_kb = 1;
    char line[128];
    while (fgets(line, sizeof(line), fp)) {
        long val;
        if (sscanf(line, "MemTotal: %ld kB", &val)     == 1) *total_kb = val;
        if (sscanf(line, "MemAvailable: %ld kB", &val) == 1) *avail_kb = val;
    }
    fclose(fp);
}

/* ─── Process Count (/proc entries that are numeric) ────────── */
static int count_processes(void) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    int count = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] >= '1' && e->d_name[0] <= '9') count++;
    }
    closedir(d);
    return count;
}

/* ─── Public: get_system_stats ──────────────────────────────── */
SystemStats get_system_stats(void) {
    SystemStats s;
    s.cpu_usage      = read_cpu_usage();
    read_mem_usage(&s.mem_total_kb, &s.mem_available_kb);
    s.mem_usage_percent = 100.0 * (1.0 - (double)s.mem_available_kb / (double)s.mem_total_kb);
    s.process_count  = count_processes();
    return s;
}

/* ─── Process Scanner (/proc/<pid>/comm) ────────────────────── */
int scan_processes(const char *target_name) {
    DIR *d = opendir("/proc");
    if (!d) return 0;

    struct dirent *e;
    char comm_path[64], comm[64];
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
        snprintf(comm_path, sizeof(comm_path), "/proc/%s/comm", e->d_name);
        FILE *fp = fopen(comm_path, "r");
        if (!fp) continue;
        if (fgets(comm, sizeof(comm), fp)) {
            comm[strcspn(comm, "\n")] = '\0';   /* strip newline */
            if (strcmp(comm, target_name) == 0) {
                fclose(fp);
                closedir(d);
                return 1;   /* found */
            }
        }
        fclose(fp);
    }
    closedir(d);
    return 0;
}

/* ─── File Integrity ─────────────────────────────────────────── */
static unsigned long xor_checksum(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    unsigned long cksum = 0;
    int c;
    while ((c = fgetc(fp)) != EOF)
        cksum ^= (unsigned long)c;
    fclose(fp);
    return cksum;
}

int watch_file_init(WatchedFile *wf, const char *path) {
    strncpy(wf->path, path, sizeof(wf->path) - 1);
    struct stat st;
    if (stat(path, &st) == 0) {
        wf->last_mtime = st.st_mtime;
        wf->checksum   = xor_checksum(path);
        wf->exists     = 1;
    } else {
        wf->last_mtime = 0;
        wf->checksum   = 0;
        wf->exists     = 0;
    }
    return wf->exists;
}

/*  Returns 1 if file changed, 0 if unchanged */
int watch_file_check(WatchedFile *wf) {
    struct stat st;
    if (stat(wf->path, &st) != 0) {
        if (wf->exists) {
            wf->exists = 0;
            return 1;   /* file disappeared — suspicious */
        }
        return 0;
    }

    unsigned long new_cksum = xor_checksum(wf->path);
    if (st.st_mtime != wf->last_mtime || new_cksum != wf->checksum) {
        wf->last_mtime = st.st_mtime;
        wf->checksum   = new_cksum;
        wf->exists     = 1;
        return 1;   /* modified */
    }
    return 0;
}

/* ─── Config Loader ──────────────────────────────────────────── */
static void trim(char *s) {
    char *p = s + strlen(s) - 1;
    while (p >= s && (*p == '\n' || *p == '\r' || *p == ' ')) *p-- = '\0';
    while (*s == ' ') memmove(s, s + 1, strlen(s));
}

static int load_config(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;

    char line[256], key[128], val[128];
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        if (sscanf(line, "%127[^=]=%127[^\n]", key, val) == 2) {
            trim(key); trim(val);
            if      (strcmp(key, "MAX_CPU")       == 0) g_config.max_cpu       = atof(val);
            else if (strcmp(key, "MAX_MEM")       == 0) g_config.max_mem       = atof(val);
            else if (strcmp(key, "WATCH_PROCESS") == 0) strncpy(g_config.watch_process, val, 63);
            else if (strcmp(key, "SCAN_INTERVAL") == 0) g_config.scan_interval = atoi(val);
            else if (strcmp(key, "LOG_PATH")      == 0) strncpy(g_config.log_path, val, 255);
        }
    }
    fclose(fp);
    return 1;
}

/* ─── Init / Cleanup ─────────────────────────────────────────── */
int monitor_init(const char *config_path) {
    if (config_path && *config_path)
        load_config(config_path);

    /* Ensure log directory exists */
    system("mkdir -p logs");

    printf("\033[1;36m");
    printf("╔══════════════════════════════════════╗\n");
    printf("║       SENTINEL SECURITY v1.0         ║\n");
    printf("║   Real-Time System Monitor (C)       ║\n");
    printf("╚══════════════════════════════════════╝\n");
    printf("\033[0m");
    printf("Config loaded  » CPU limit: %.0f%%  MEM limit: %.0f%%  Interval: %ds\n\n",
           g_config.max_cpu, g_config.max_mem, g_config.scan_interval);

    log_alert(LEVEL_LOW, "Sentinel started");
    return 1;
}

void monitor_cleanup(void) {
    log_alert(LEVEL_LOW, "Sentinel stopped");
    printf("\n\033[1;36m[*] Sentinel shutting down. Goodbye.\033[0m\n");
}
