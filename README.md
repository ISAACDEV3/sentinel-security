# 🛡️ Sentinel Security

> A lightweight **security monitoring simulator** written in C.  
> Demonstrates real-world detection concepts — *not* production antivirus software.

---

## Features

| Module | What it does |
|---|---|
| **System Monitor** | Reads CPU & memory from `/proc/stat` and `/proc/meminfo` in real time |
| **Rule Engine** | 5 built-in detection rules with `LOW / MEDIUM / HIGH` severity levels |
| **Process Scanner** | Scans `/proc/<pid>/comm` for a configurable suspicious process name |
| **File Integrity Monitor (FIM)** | Watches `/etc/passwd`, `/etc/shadow`, `/etc/hosts`, `/etc/crontab` — detects timestamp or checksum changes |
| **Automated Response** | Logs, prints coloured banner, and optionally sends `SIGTERM` to suspicious process |
| **Structured Logging** | Timestamped alerts written to `logs/alerts.log` |
| **Config File** | `config.conf` — tune thresholds without recompiling |

---

## Build

```bash
make          # build release binary
make debug    # build with -g debug symbols
make clean    # remove objects and binary
```

Requires: GCC, Linux (uses `/proc` filesystem).

---

## Run

```bash
./sentinel               # uses config.conf by default
./sentinel myconfig.conf # custom config
```

Press **Ctrl+C** to stop cleanly.

---

## Config Reference (`config.conf`)

```
MAX_CPU=85           # CPU % that triggers HIGH alert
MAX_MEM=85           # Memory % that triggers HIGH alert
WATCH_PROCESS=nc     # Process name to watch (empty = disabled)
SCAN_INTERVAL=2      # Seconds between scans
LOG_PATH=logs/alerts.log
```

---

## Alert Levels

| Level | Colour | Meaning |
|---|---|---|
| `LOW` | 🟢 Green | Informational (start/stop events) |
| `MEDIUM` | 🟡 Yellow | Elevated usage, monitor closely |
| `HIGH` | 🔴 Red | Threshold exceeded or integrity violation |

---

## Project Structure

```
sentinel/
├── src/
│   ├── main.c       — main loop, FIM, orchestration
│   ├── monitor.c    — stats collection, logging, config loader, file watching
│   ├── detect.c     — rule-based detection engine
│   └── response.c   — automated response actions
├── include/
│   ├── monitor.h    — shared types, config, API declarations
│   └── detect.h     — detection rule types
├── logs/
│   └── alerts.log   — generated at runtime
├── config.conf
├── Makefile
└── README.md
```

---

## Detection Rules

| Rule ID | Trigger | Level |
|---|---|---|
| `HIGH_CPU` | CPU ≥ MAX_CPU | HIGH |
| `ELEVATED_CPU` | CPU ≥ 75% of MAX_CPU | MEDIUM |
| `HIGH_MEM` | Memory ≥ MAX_MEM | HIGH |
| `ELEVATED_MEM` | Memory ≥ 75% of MAX_MEM | MEDIUM |
| `PROCESS_BOMB` | Process count > 500 | HIGH |
| `WATCH_PROCESS` | Configured process running | HIGH |
| `FIM_VIOLATION` | Watched file modified | HIGH |

---

## Notes

- The **kill response** is simulated by default (prints what it *would* do).  
  Compile with `-DENABLE_KILL` to activate real `SIGTERM` (requires appropriate permissions).
- This project is an **educational simulator** demonstrating concepts like:  
  `/proc` filesystem parsing, rule engines, file integrity monitoring, signal handling.

---

*Built with C · Linux · No external dependencies*
