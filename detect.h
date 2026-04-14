#ifndef DETECT_H
#define DETECT_H

#include "monitor.h"

/* ─── Detection Rule ────────────────────────────────────────── */
typedef struct {
    char       name[64];
    AlertLevel level;
    int  (*check)(const SystemStats *stats);   /* returns 1 = triggered */
    char       message[128];
} DetectionRule;

/* ─── Public API ────────────────────────────────────────────── */
void detect_init(void);
int  detect_threats(const SystemStats *stats);   /* returns threat count */

#endif /* DETECT_H */
