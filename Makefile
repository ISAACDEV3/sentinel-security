# ─── Sentinel Security Simulator — Makefile ─────────────────────
CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -Iinclude
TARGET  = sentinel
SRCS    = src/main.c src/monitor.c src/detect.c src/response.c
OBJS    = $(SRCS:.c=.o)

# Add -DENABLE_KILL to actually send SIGTERM (requires root for other users)
# CFLAGS += -DENABLE_KILL

.PHONY: all clean run debug

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^
	@echo ""
	@echo "  ✓  Built: ./$(TARGET)"
	@echo "  →  Run:   ./$(TARGET) [config.conf]"
	@echo ""

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

run: all
	./$(TARGET) config.conf

debug: CFLAGS += -g -DDEBUG
debug: all

clean:
	rm -f $(OBJS) $(TARGET)
	@echo "  ✓  Cleaned"
