# SPDX-License-Identifier: Apache-2.0
#
# Reproducible static x86_64 C11 build for `rustic-app-agent`.
# All build outputs default to `/tmp/rustic-app-agent-build` (or caller-supplied
# `BUILD_DIR` / `OUT`) so compiled artifacts NEVER pollute the Git working tree.

CC ?= gcc
BUILD_DIR ?= /tmp/rustic-app-agent-build
OUT ?= $(BUILD_DIR)/rustic-app-agent
TEST_BIN ?= $(BUILD_DIR)/test_app_agent

CFLAGS ?= -std=c11 -O2 -Os -Wall -Wextra -Werror -D_GNU_SOURCE -ffunction-sections -fdata-sections -ffile-prefix-map=$(CURDIR)=.
LDFLAGS ?= -static -s -Wl,--gc-sections -Wl,--build-id=none

CORE_SRCS := protocol.c desktop_scan.c proc_mgr.c wine_mgr.c mac_mgr.c android_mgr.c ios_mgr.c
AGENT_SRCS := $(CORE_SRCS) main.c
TEST_SRCS := $(CORE_SRCS) test_app_agent.c

.PHONY: all test clean

all: $(OUT)

$(OUT): $(AGENT_SRCS) protocol.h
	@mkdir -p "$(dir $(OUT))"
	$(CC) $(CFLAGS) $(AGENT_SRCS) -o "$(OUT)" $(LDFLAGS)

$(TEST_BIN): $(TEST_SRCS) protocol.h
	@mkdir -p "$(dir $(TEST_BIN))"
	$(CC) $(CFLAGS) $(TEST_SRCS) -o "$(TEST_BIN)" -Wl,--gc-sections

test: $(TEST_BIN)
	"$(TEST_BIN)"

clean:
	rm -rf "$(BUILD_DIR)"
