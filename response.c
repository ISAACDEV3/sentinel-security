/*
 * response.c — automated response actions
 * Sentinel Security Simulator
 */

#include "../include/monitor.h"
#include <signal.h>
#include <dirent.h>
#include <ctype.h>

/* ─── Find PID by process name ──────────────────────────────── */
static pid_t find_pid_by_name(const char *target) {
    DIR *d = opendir("/proc");
    if (!d) return -1;

    struct dirent *e;
    char comm_path[64], comm[64];

    while ((e = readdir(d)) != NULL) {
        /* Skip non-numeric entries */
        int is_pid = 1;
        for (int i = 0; e->d_name[i]; i++) {
            if (!isdigit((unsigned char)e->d_name[i])) { is_pid = 0; break; }
        }
        if (!is_pid) continue;

        snprintf(comm_path, sizeof(comm_path), "/proc/%s/comm", e->d_name);
        FILE *fp = fopen(comm_path, "r");
        if (!fp) continue;

        if (fgets(comm, sizeof(comm), fp)) {
            comm[strcspn(comm, "\n")] = '\0';
            if (strcmp(comm, target) == 0) {
                fclose(fp);
                closedir(d);
                return (pid_t)atoi(e->d_name);
            }
        }
        fclose(fp);
    }
    closedir(d);
    return -1;
}

/* ─── Response: terminate suspicious process ────────────────── */
/*
 * NOTE: In a real system this requires root privileges.
 * Here we simulate the lookup and print the action that would be taken.
 * Actual kill() call is guarded behind ENABLE_KILL compile flag.
 */
void response_kill_process(const char *process_name) {
    pid_t pid = find_pid_by_name(process_name);

    if (pid < 0) {
        printf("\033[1;33m[RESPONSE] Process '%s' not found — may have exited.\033[0m\n",
               process_name);
        return;
    }

    char msg[200];
    snprintf(msg, sizeof(msg),
             "Auto-response: terminating suspicious process '%s' (PID %d)",
             process_name, (int)pid);

    trigger_alert(LEVEL_HIGH, msg);

#ifdef ENABLE_KILL
    if (kill(pid, SIGTERM) == 0) {
        printf("\033[1;31m[RESPONSE] SIGTERM sent to PID %d\033[0m\n", (int)pid);
    } else {
        perror("[RESPONSE] kill() failed");
    }
#else
    printf("\033[1;33m[RESPONSE][SIM] Would send SIGTERM to PID %d "
           "(compile with -DENABLE_KILL to activate)\033[0m\n", (int)pid);
#endif
}

/* ─── Response: raise a user-visible warning banner ─────────── */
void response_warn_banner(const char *reason) {
    printf("\n\033[1;41m");
    printf("  !! SECURITY ALERT !! — %s  ", reason);
    printf("\033[0m\n\n");
}
