# libsileosbx — iOS dylib, built the same way BaseBin builds duosupervisor
# (plain clang against the iPhoneOS SDK, see ../duosupervisor/Makefile).
#
#   make                      -> ./libsileosbx.dylib, ad-hoc signed, NO entitlements
#   make -f Makefile.host     -> host syntax check (Linux or macOS), no product
#
# It is NOT a basebin component and is not copied into .build: it is loaded
# into Sileo, not into anything Dopamine runs. CI hands it to
# tools/sileo_prep.py, which copies it into Sileo.app/Frameworks and adds the
# load command; the Mac then re-signs the whole Sileo bundle with the one
# Apple Development identity (library validation: every dylib Sileo loads
# must carry the same Team ID as the Sileo executable).
#
# Sileo 2.5.1 (Procursus rootless, iphoneos-arm64) is a plain arm64 binary,
# so the arm64 slice is the one that runs; arm64e is carried along so the
# same dylib would also load into an arm64e build.
TARGET  = libsileosbx.dylib
CC      = clang
SDK    ?= $(shell xcrun --sdk iphoneos --show-sdk-path)
ARCHS  ?= arm64 arm64e
CFLAGS  = -I./src -isysroot $(SDK) $(addprefix -arch ,$(ARCHS)) -miphoneos-version-min=15.0 \
          -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter -fPIC
LDFLAGS = -dynamiclib -install_name @executable_path/Frameworks/$(TARGET)
SRC     = src/libsileosbx.c

all: sign

sign: $(TARGET)
	@ldid -Cadhoc -s $<

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC)

clean:
	@rm -f $(TARGET)

.PHONY: all sign clean
