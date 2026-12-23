# Standalone build of the dfsan sparse shadow storage and its tests.
#
#   make            # plain, tsan, asan, bench binaries
#   make check      # run all three test builds (see run_tsan.sh)
#
# Uses the host clang++ (any version with -fsanitize=thread); the storage
# source is C++14 so it also builds with the runtime's clang-12 toolchain.

CXX      ?= clang++
CXXFLAGS ?= -O2 -g
COMMON   := -std=c++17 -Wall -Wextra -Wno-unused-parameter -pthread \
            -DSHADOW_MEMORY_DEBUG -I..
SRC      := ../shadow_memory.cpp shadow_memory_test.cpp
HDR      := ../shadow_memory.h

all: plain tsan asan bench

plain: shadow_memory_test_plain
tsan:  shadow_memory_test_tsan
asan:  shadow_memory_test_asan
bench: shadow_memory_bench

shadow_memory_test_plain: $(SRC) $(HDR)
	$(CXX) $(CXXFLAGS) $(COMMON) $(SRC) -o $@

shadow_memory_test_tsan: $(SRC) $(HDR)
	$(CXX) $(CXXFLAGS) $(COMMON) -fsanitize=thread $(SRC) -o $@

shadow_memory_test_asan: $(SRC) $(HDR)
	$(CXX) $(CXXFLAGS) $(COMMON) -fsanitize=address,undefined $(SRC) -o $@

# Release-mode storage (no debug assertions) for the microbenchmark.
shadow_memory_bench: $(SRC) $(HDR)
	$(CXX) -O3 -std=c++17 -pthread -I.. $(SRC) -o $@

check: all
	./run_tsan.sh

clean:
	rm -f shadow_memory_test_plain shadow_memory_test_tsan \
	      shadow_memory_test_asan shadow_memory_bench

.PHONY: all plain tsan asan bench check clean
