# libhwmock -- see README.md
#
#   make              cross-build build/libhwmock.so.{armel,mipseb,mipsel}
#   make install      ... and copy them to ../../binaries/
#   make host         x86_64 test build (build/libhwmock.so.host, never installed)
#   make clean

BUILD  ?= build
BINDIR ?= ../../binaries

CC_ARMEL  ?= arm-linux-gnueabi-gcc
CC_MIPSEB ?= mips-linux-gnu-gcc
CC_MIPSEL ?= mipsel-linux-gnu-gcc
CC_HOST   ?= gcc

SRCS = hwmock.c
HDRS = arch.h

# freestanding, no libc, no stack protector / fortify, no compiler-generated
# memset/memcpy calls, no unwind tables; only open/open64/__libc_open/ioctl/
# read/close are exported (visibility("default") in the source)
CFLAGS_COMMON = -std=gnu99 -O2 -Wall -Wextra -fPIC -fno-stack-protector \
	-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -ffreestanding -fno-builtin \
	-fno-tree-loop-distribute-patterns -fno-unwind-tables \
	-fno-asynchronous-unwind-tables -fvisibility=hidden
# no DT_NEEDED, no symbol versions, SysV hash (old uClibc ld.so has no GNU hash)
LDFLAGS_COMMON = -shared -nostdlib -Wl,--hash-style=sysv -Wl,-z,noexecstack \
	-Wl,-z,norelro

ARCH_ARMEL  = -march=armv6 -mfloat-abi=soft -marm
ARCH_MIPSEB = -EB -mabi=32 -march=mips1 -mfp32
ARCH_MIPSEL = -EL -mabi=32 -march=mips1 -mfp32

ARCHES  = armel mipseb mipsel
TARGETS = $(addprefix $(BUILD)/libhwmock.so.,$(ARCHES))

all: $(TARGETS)

$(BUILD):
	mkdir -p $@

$(BUILD)/libhwmock.so.armel: $(SRCS) $(HDRS) | $(BUILD)
	$(CC_ARMEL) $(CFLAGS_COMMON) $(ARCH_ARMEL) $(LDFLAGS_COMMON) -o $@ $(SRCS)

$(BUILD)/libhwmock.so.mipseb: $(SRCS) $(HDRS) | $(BUILD)
	$(CC_MIPSEB) $(CFLAGS_COMMON) $(ARCH_MIPSEB) $(LDFLAGS_COMMON) -o $@ $(SRCS)

$(BUILD)/libhwmock.so.mipsel: $(SRCS) $(HDRS) | $(BUILD)
	$(CC_MIPSEL) $(CFLAGS_COMMON) $(ARCH_MIPSEL) $(LDFLAGS_COMMON) -o $@ $(SRCS)

# host build: HWMOCK_TEST enables the HWMOCK_CONF / HWMOCK_CONSOLE path overrides
host: $(BUILD)/libhwmock.so.host

$(BUILD)/libhwmock.so.host: $(SRCS) $(HDRS) | $(BUILD)
	$(CC_HOST) $(CFLAGS_COMMON) -DHWMOCK_TEST $(LDFLAGS_COMMON) -o $@ $(SRCS)

install: $(TARGETS)
	mkdir -p $(BINDIR)
	for a in $(ARCHES); do cp -f $(BUILD)/libhwmock.so.$$a $(BINDIR)/libhwmock.so.$$a || exit 1; done

clean:
	rm -rf $(BUILD)

.PHONY: all host install clean
