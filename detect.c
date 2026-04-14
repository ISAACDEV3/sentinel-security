/*
 * detect.c — rule-based detection engine
 * Each rule is a small function; the engine loops over all rules each cycle.
 * Sentinel Security Simulator
 */

#include "../include/detect.h"

/* ─── Rule Implementations ──────────────────────────────────── */

static int rule_high_cpu(const SystemStats *s) {
    return s->cpu_usage >= g_config.max_cpu;
}

static int rule_medium_cpu(const SystemStats *s) {
    return s->cpu_usage >= g_config.max_cpu * 0.75 &&
           s->cpu_usage <  g_config.max_cpu;
}

static int rule_high_mem(const SystemStats *s) {
    return s->mem_usage_percent >= g_config.max_mem;
}

static int rule_medium_mem(const SystemStats *s) {
    return s->mem_usage_percent >= g_config.max_mem * 0.75 &&
           s->mem_usage_percent <  g_config.max_mem;
}

static int rule_process_bomb(const SystemStats *s) {
    return s->process_count > 500;   /* > 500 procs = suspicious fork storm */
}

/* ─── Rule Table ─────────────────────────────────────────────── */
static DetectionRule rules[] = {
    {
        "HIGH_CPU",
        LEVEL_HIGH,
        rule_high_cpu,
        "CPU usage critically high — possible cryptominer or runaway process"
    },
    {
        "ELEVATED_CPU",
        LEVEL_MEDIUM,
        rule_medium_cpu,
        "CPU usage elevated — system under unusual load"
    },
    {
        "HIGH_MEM",
        LEVEL_HIGH,
        rule_high_mem,
        "Memory usage critically high — possible memory leak or DoS"
    },
    {
        "ELEVATED_MEM",
        LEVEL_MEDIUM,
        rule_medium_mem,
        "Memory usage elevated — approaching dangerous levels"
    },
    {
        "PROCESS_BOMB",
        LEVEL_HIGH,
        rule_process_bomb,
        "Abnormal process count — possible fork bomb or process injection"
    },
};

static int rule_count = sizeof(rules) / sizeof(rules[0]);

/* ─── Public: detect_init ───────────────────────────────────── */
void detect_init(void) {
    printf("\033[1;35m[*] Detection engine loaded (%d rules)\033[0m\n", rule_count);
}

/* ─── Public: detect_threats ────────────────────────────────── */
int detect_threats(const SystemStats *stats) {
    int triggered = 0;

    for (int i = 0; i < rule_count; i++) {
        if (rules[i].check(stats)) {
            trigger_alert(rules[i].level, rules[i].message);
            triggered++;
        }
    }

    /* Watch for configured suspicious process name */
    if (g_config.watch_process[0] != '\0') {
        if (scan_processes(g_config.watch_process)) {
            char msg[200];
            snprintf(msg, sizeof(msg),
                     "Watched process detected: '%s'", g_config.watch_process);
            trigger_alert(LEVEL_HIGH, msg);
            triggered++;
        }
    }

    return triggered;
}
