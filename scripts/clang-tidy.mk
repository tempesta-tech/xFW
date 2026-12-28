# SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

CLANG_TIDY ?= clang-tidy
TIDY_EXT ?= cc
TIDY_OBJ_DIR ?= $(OBJ_DIR)
TIDY_FLAGS ?= $(CLANG_CXX_TOOLCHAIN) $(CPPFLAGS) $(CXXFLAGS) $(INCLUDES)

# Only check objects whose source is in this module (including subdirectories).
# Some modules also link objects built from generated or third-party sources.
tidy_sources := $(wildcard $(patsubst $(TIDY_OBJ_DIR)/%.o,%.$(TIDY_EXT),$(OBJECTS)))
tidy_objects := $(patsubst %.$(TIDY_EXT),$(TIDY_OBJ_DIR)/%.o,$(tidy_sources))
tidy_targets := $(addsuffix .tidy,$(tidy_sources))

# Check even an up-to-date object. An order-only prerequisite lets make reuse
# the object after a successful check and blocks compilation if the check fails.
$(tidy_objects): $(TIDY_OBJ_DIR)/%.o: | %.$(TIDY_EXT).tidy
.PHONY: $(tidy_targets)
$(tidy_targets): %.tidy: % $(TIDY_DEPS)
	$(CLANG_TIDY) $< -- $(TIDY_FLAGS)
