# SPDX-License-Identifier: Apache-2.0
#
# Reproducible static x86_64 C11 build for `rustic-wayland-bridge`
# (Zero-dependency Wayland proxy compositor speaking real Wayland wire
# protocol + SCM_RIGHTS wl_shm + xdg_toplevel + wl_seat + WL-BRIDGE v1).
#
# All build outputs default to `/tmp/rustic-wayland-bridge-build` (or
# caller-supplied `BUILD_DIR` / `OUT`) so compiled artifacts NEVER pollute
# the Git working tree.

CC ?= gcc
BUILD_DIR ?= /tmp/rustic-wayland-bridge-build
OUT ?= $(BUILD_DIR)/rustic-wayland-bridge
TEST_BIN ?= $(BUILD_DIR)/test_wayland_bridge

CFLAGS ?= -std=c11 -O2 -Os -Wall -Wextra -Werror -D_GNU_SOURCE -ffunction-sections -fdata-sections -ffile-prefix-map=$(CURDIR)=.
LDFLAGS ?= -static -s -Wl,--gc-sections -Wl,--build-id=none

CORE_SRCS := wl_bridge_proto.c wl_wire.c compositor.c
BRIDGE_SRCS := $(CORE_SRCS) main.c
TEST_SRCS := $(CORE_SRCS) test_wayland_bridge.c
HDRS := wl_bridge_proto.h wl_wire.h

.PHONY: all test clean

all: $(OUT)

$(OUT): $(BRIDGE_SRCS) $(HDRS)
	@mkdir -p "$(dir $(OUT))"
	$(CC) $(CFLAGS) $(BRIDGE_SRCS) -o "$(OUT)" $(LDFLAGS)

$(TEST_BIN): $(TEST_SRCS) $(HDRS)
	@mkdir -p "$(dir $(TEST_BIN))"
	$(CC) $(CFLAGS) $(TEST_SRCS) -o "$(TEST_BIN)" -Wl,--gc-sections

test: $(TEST_BIN)
	"$(TEST_BIN)"

clean:
	rm -rf "$(BUILD_DIR)"
