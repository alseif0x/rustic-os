# SPDX-License-Identifier: Apache-2.0
#
# Reproducible static x86_64 C11 build for `rustic-dd-agent`.
# All build outputs default to `/tmp/rustic-dd-agent-build` (or caller-supplied
# `BUILD_DIR` / `OUT`) so compiled artifacts NEVER pollute the Git working tree.

CC ?= gcc
BUILD_DIR ?= /tmp/rustic-dd-agent-build
OUT ?= $(BUILD_DIR)/rustic-dd-agent
TEST_BIN ?= $(BUILD_DIR)/test_agent

CFLAGS ?= -std=c11 -O2 -Os -Wall -Wextra -Werror -D_GNU_SOURCE -ffunction-sections -fdata-sections -ffile-prefix-map=$(CURDIR)=.
LDFLAGS ?= -static -s -Wl,--gc-sections -Wl,--build-id=none

CORE_SRCS := protocol.c sys_bringup.c net_bridge.c bt_bridge.c blk_bridge.c audio_bridge.c input_bridge.c
AGENT_SRCS := $(CORE_SRCS) main.c
TEST_SRCS := $(CORE_SRCS) test_agent.c

.PHONY: all test clean

all: $(OUT)

$(OUT): $(AGENT_SRCS) protocol.h net_bridge.h
	@mkdir -p "$(dir $(OUT))"
	$(CC) $(CFLAGS) $(AGENT_SRCS) -o "$(OUT)" $(LDFLAGS)

$(TEST_BIN): $(TEST_SRCS) protocol.h net_bridge.h
	@mkdir -p "$(dir $(TEST_BIN))"
	$(CC) $(CFLAGS) $(TEST_SRCS) -o "$(TEST_BIN)" -Wl,--gc-sections

test: $(TEST_BIN)
	"$(TEST_BIN)"

clean:
	rm -rf "$(BUILD_DIR)"
