# duosupervisor — iOS build, the same way BaseBin builds its other tools
# (plain clang against the iPhoneOS SDK, see ../jbctl/Makefile).
#
#   make            -> ./duosupervisor, ad-hoc signed with NO entitlements
#   make -f Makefile.host test   -> host build + tests (Linux or macOS)
#
# Signing is deliberately `ldid -Cadhoc -s`: the Procursus entitlement set
# (platform-application + ~200 com.apple.private.*) makes AMFI reject an ad-hoc
# binary on iOS 27.2.1 (notes/swarm/B9-unsigned-exec.md §6.1). Development
# signing with one Apple Development identity is optional and documented in
# README.md; it is needed only if library validation turns out to block
# ad-hoc dylibs (B9 §6.2).
TARGET = duosupervisor
CC = clang
SDK ?= $(shell xcrun --sdk iphoneos --show-sdk-path)
CFLAGS = -I./src -isysroot $(SDK) -arch arm64 -miphoneos-version-min=15.0 -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter
SRC = $(wildcard src/*.c)
HDR = $(wildcard src/*.h)

all: sign

sign: $(TARGET)
	@ldid -Cadhoc -s $<

$(TARGET): $(SRC) $(HDR)
	python3 tools/mkstubs.py tbd
	$(CC) $(CFLAGS) -nostdlib -o $@ $(SRC) -Ltbd -lsystem_kernel -lsystem_c -lsystem_malloc -lsystem_pthread -lsystem_platform -lsystem_sandbox $(shell $(CC) -print-resource-dir)/lib/darwin/libclang_rt.ios.a -Wl,-dead_strip

clean:
	@rm -f $(TARGET)

.PHONY: all sign clean
