CFLAGS=-O2 -fPIC -Wall
LDFLAGS=-shared -nostdlib

TARGET=libnvram.so libnvram_ioctl.so

all: $(SOURCES) $(TARGET)

nvram.o nvram_ioctl.o: nvram.c nvram.h config.h alias.c alias.h

libnvram.so: nvram.o
	$(CC) $(LDFLAGS) $< -o $@

libnvram_ioctl.so: nvram_ioctl.o
	$(CC) $(LDFLAGS) $< -o $@

.c.o:
	$(CC) -c $(CFLAGS) $< -o $@

nvram_ioctl.o: nvram.c
	$(CC) -c $(CFLAGS) -DFIRMAE_KERNEL $< -o $@

clean:
	rm -f *.o libnvram.so libnvram_ioctl.so

.PHONY: all clean guest

# Keep locally rebuilt guest libraries separate from download.sh's verified releases.
GUEST_DIR ?= ../../binaries/local
GUEST_CFLAGS = -std=gnu11 -O2 -fPIC -fno-stack-protector -U_FORTIFY_SOURCE \
               -D_FORTIFY_SOURCE=0 -D_TIME_BITS=32 -D_FILE_OFFSET_BITS=32
GUEST_LDFLAGS = -shared -nostdlib -Wl,--hash-style=sysv -Wl,-z,noexecstack
ARCHES = armel mipseb mipsel
GUEST_LIBS = $(foreach arch,$(ARCHES),$(GUEST_DIR)/libnvram.so.$(arch) $(GUEST_DIR)/libnvram_ioctl.so.$(arch))
CC_armel ?= arm-linux-gnueabi-gcc
CC_mipseb ?= mips-linux-gnu-gcc
CC_mipsel ?= mipsel-linux-gnu-gcc
FLAGS_armel = -march=armv6 -mfloat-abi=soft -marm
FLAGS_mipseb = -EB -mabi=32 -march=mips1 -mfp32
FLAGS_mipsel = -EL -mabi=32 -march=mips1 -mfp32

guest_arch = $(subst .,,$(suffix $@))

guest: $(GUEST_LIBS)

$(GUEST_DIR)/libnvram_ioctl.so.%: GUEST_DEFINE = -DFIRMAE_KERNEL
$(GUEST_LIBS): nvram.c nvram.h config.h alias.c alias.h Makefile
	mkdir -p "$(GUEST_DIR)"
	@set -e; tmp=$$(mktemp "$@.XXXXXX"); trap 'rm -f "$$tmp"' EXIT; \
	$(CC_$(guest_arch)) $(GUEST_CFLAGS) $(FLAGS_$(guest_arch)) $(GUEST_DEFINE) $(GUEST_LDFLAGS) $< -o "$$tmp"; chmod 755 "$$tmp"; mv -f "$$tmp" "$@"
