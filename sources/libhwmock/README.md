# libhwmock

`libhwmock.so` is an `LD_PRELOAD` library for emulated firmware. Some vendor
daemons (watchdog feeders, GPIO/LED daemons, I2C/SPI sensor pollers) exit or
loop when a hardware device node is missing in QEMU. libhwmock gives them a
harmless stand-in: when `open()` of a listed path fails because the node or its
driver is missing, the caller gets a descriptor on `/dev/null`, and `ioctl()` and
`read()` on that descriptor are answered by a small model of the device kind.

It is a fallback only. It never replaces a node that exists and opens.

## Build

The guest libraries need the Ubuntu/Debian cross compilers
`gcc-arm-linux-gnueabi`, `gcc-mips-linux-gnu` and `gcc-mipsel-linux-gnu`.

```sh
make -C sources/libhwmock install   # build/libhwmock.so.{armel,mipseb,mipsel} -> binaries/
make -C sources/libhwmock           # build only (sources/libhwmock/build/)
make -C sources/libhwmock host      # x86_64 test build: build/libhwmock.so.host (never installed)
make -C sources/libhwmock clean
```

`BUILD=<dir>` and `BINDIR=<dir>` override the output directories; `CC_ARMEL`,
`CC_MIPSEB`, `CC_MIPSEL` and `CC_HOST` override the compilers. `install.sh`
runs `make -C sources/libhwmock install` only when the three cross compilers
are present, and never fails because of it.

The libraries are freestanding: `-nostdlib`, no `DT_NEEDED`, no symbol
versions, SysV hash only (old uClibc `ld.so`), no stack protector, no
compiler-generated `memset`/`memcpy`, no integer division (ARMv6 has no divide
instruction and there is no libgcc). The only undefined symbol in the guest
builds is the weak `__errno_location`, which uClibc 0.9.29/0.9.32 and glibc
export (the host test build also uses the weak `__environ`). ARM: EABI5
soft-float, `-march=armv6 -marm`. MIPS: o32, MIPS I, PIC
(`e_flags` 0x1007, same as the prebuilt libnvram). System calls are issued with
inline assembly (`arch.h`), so `dlsym`/libdl are not needed. On MIPS every
`syscall` instruction is directly preceded by `li v0,<nr>` in a `.set
noreorder` block: kernels before 2.6.36 restart an interrupted system call by
re-running the instruction before `syscall`, so it must reload the number (the
tests check this in the disassembly). The build includes the kernel UAPI headers
`<asm/stat.h>` and `<asm/unistd.h>` (installed with the cross compilers): the
`struct stat64` layouts come from there, and libhwmock's own syscall numbers are
checked against them at compile time.

`tests/unit/test_libhwmock.py` builds the host variant and a C driver
(`tests/unit/hwmock_driver.c`) and runs it under `LD_PRELOAD`; if the cross
compilers are installed it also builds the guest variants and checks them with
`readelf`.

## Use in the guest

| What | Where |
|------|-------|
| library | `/firmadyne/libhwmock.so` (from `binaries/libhwmock.so.<arch>`) |
| table | `/firmadyne/hwmock.conf` -- also the on-switch |
| preload | appended to `LD_PRELOAD`, after `libnvram.so` / `libnvram_ioctl.so` |

The guest-side wiring (init wrapper, copying the files) is done by FirmAE's
image preparation, not by this directory. It installs the table only when the
host asked for hardware mocking, so libhwmock is **enabled exactly when
`/firmadyne/hwmock.conf` can be opened and read** (an empty table enables it but
mocks nothing). The environment is not consulted: daemons replace it when they
start children (see "exec" below). `FIRMAE_HWMOCK` in the environment is
tolerated and ignored.

Nothing happens at load time: there is no constructor and no `DT_INIT`. The
table is read on the first `open()` that fails with ENOENT, ENODEV or ENXIO, or
on the first `execve()`/`execle()` (PID 1 loads the library before `/proc` and
other mounts exist). It is read once per process.

### Interposed functions

`open`, `open64`, `__libc_open`, `ioctl`, `read`, `close`, `execve`, `execle`.
For any descriptor that libhwmock did not create, the first six are thin
wrappers around the raw system call (errno is set through `__errno_location`).
`open` reads the mode argument only when `O_CREAT` is set; flags are passed
through unchanged (`open64` adds `O_LARGEFILE`).

`open(path)` is mocked only if all of these hold:

1. the table could be read (libhwmock is enabled);
2. the real `open()` failed with ENOENT, ENODEV or ENXIO;
3. `path` matches a rule in the table.

The mocked descriptor is a real descriptor on `/dev/null`, opened with the
caller's access mode (plus `O_NONBLOCK`/`O_CLOEXEC` if given), so `write()`,
`poll()`, `fstat()`, `dup()` and `close()` behave sanely and writes succeed.

### exec

Some service daemons start their children with a fixed environment (DIR-868L's
`servd`: `execle(..., {"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "HOME=/", NULL})`),
which drops `LD_PRELOAD`, so the children never load libhwmock. When enabled,
`execve()` and `execle()` therefore keep libhwmock -- and only libhwmock, not
libnvram or anything else -- in the child's `LD_PRELOAD`:

* if the given environment's first `LD_PRELOAD` entry already contains
  `/firmadyne/libhwmock.so` as a whole entry (separators: blank, tab, `:`), it is
  passed unchanged;
* otherwise a copy of the pointer array is built on the stack in which that
  entry becomes `LD_PRELOAD=<old value> /firmadyne/libhwmock.so`, or
  `LD_PRELOAD=/firmadyne/libhwmock.so` is added if there is none;
* the raw `execve` system call is issued with the copy. The caller's array and
  strings are never modified, nothing is allocated, nothing else (no
  `FIRMAE_HWMOCK`) is added.

Caps: 1024 environment entries and 1024 bytes for the new `LD_PRELOAD` entry --
beyond them the original environment is passed unchanged; `execle` takes at most
1024 arguments (more: -1 E2BIG). When disabled, both are a plain `execve` system
call. Failures return -1 with the kernel's errno and the caller continues.
`execv`, `execvp`, `execl` and `execlp` use the current environment, which
still has `LD_PRELOAD`, and are not interposed; uClibc 0.9.29/0.9.32 do not
export `execvpe` (checked on the WNAP320 and DIR-868L libc), so it is not
interposed either. libc-internal execs (`system()`, `popen()`) use the current
environment too. Stack use of an `execle` call is about 9 KiB (32-bit).

## hwmock.conf

```
# comment
<path-pattern> <kind> [key=value ...]
/dev/watchdog   watchdog timeout=30
/dev/gpio*      gpio value=1
/dev/i2c-*      i2c fill=0xff
/dev/spidev*    spi
/dev/foo        null
```

* The pattern is an absolute path, matched exactly against the string the
  program passed (no normalisation, no symlinks), or a prefix if it ends in
  `*`. `*` anywhere else makes the line invalid. The first matching line wins.
* Numbers are decimal or `0x` hex. Keys: `timeout=` (watchdog, 1..65535,
  default 60), `value=` (gpio, 32 bit, default 0), `fill=` (i2c/spi, 0..255,
  default 0xff). Unknown keys are ignored; a bad value for a known key, an
  unknown kind, a missing kind or a relative path makes the line invalid.
  Invalid lines are skipped silently. `\r` is treated as blank, so CRLF files work.
* A `#` at the start of a field ends the line.
* Limits: the first 8 KiB of the file are read, lines of 256 bytes or more are
  skipped, a last line cut by the 8 KiB limit is skipped, at most 32 rules,
  patterns shorter than 128 bytes.

## Device models

All writes go only to pointers the caller passed. Lengths are validated before
anything is written. Caller memory is never dereferenced directly; see
"Caller memory" below.

**watchdog** (`<linux/watchdog.h>`): `WDIOC_GETSUPPORT` fills a zeroed
`watchdog_info` (options `SETTIMEOUT|MAGICCLOSE|KEEPALIVEPING`, identity
`firmae-hwmock`); `GETSTATUS`/`GETBOOTSTATUS` give 0; `KEEPALIVE` and
`SETOPTIONS` succeed; `SETTIMEOUT` (1..65535, else EINVAL) stores and echoes the
value; `GETTIMEOUT` and `GETTIMELEFT` give the stored timeout. Anything else:
ENOTTY. `read()` behaves like `/dev/null`.

**gpio** -- a heuristic, not a model of any real GPIO driver (vendor GPIO
character devices have no common interface): every ioctl returns 0; if the
request encodes a read direction with a 4-byte size and the pointer is not NULL,
`value=` is stored there as a native-endian 32-bit integer. `read()` with
count >= 4 stores `value=` the same way and returns 4, otherwise returns 0.

**i2c** (`<linux/i2c-dev.h>`): `I2C_SLAVE`, `I2C_SLAVE_FORCE`, `I2C_TENBIT`,
`I2C_PEC`, `I2C_RETRIES`, `I2C_TIMEOUT` succeed. `I2C_FUNCS` reports
`I2C | SMBUS_QUICK | SMBUS_BYTE | SMBUS_BYTE_DATA | SMBUS_WORD_DATA |
SMBUS_BLOCK_DATA | SMBUS_I2C_BLOCK`. `I2C_RDWR`: 1..42 messages, each at most
8192 bytes (else EINVAL); read messages are filled with the `fill=` byte; returns
the number of messages. `I2C_SMBUS`: reads of byte/word/block/I2C-block data
(block length 32, I2C block length as requested, 1..32) get the fill byte;
writes succeed. `read()` fills up to 8192 bytes. Anything else: ENOTTY.

**spi** (`<linux/spi/spidev.h>`): `SPI_IOC_{RD,WR}_{MODE,MODE32,LSB_FIRST,
BITS_PER_WORD,MAX_SPEED_HZ}` store and return per-descriptor values (defaults:
mode 0, MSB first, 8 bits, 1 MHz). `SPI_IOC_MESSAGE(n)`: the transfer count
comes from the request's size field (must be a multiple of 32, else EINVAL;
non-write direction: ENOTTY); each transfer at most 64 KiB and the total at
most 1 MiB (else EINVAL); every `rx_buf` is filled with the fill byte; returns
the total length. `read()` fills up to 4096 bytes. Other requests: ENOTTY.

**null**: every ioctl returns 0; `read()` behaves like `/dev/null`.

The request numbers are computed per architecture: MIPS uses a different ioctl
encoding (13-bit size, 3-bit direction, `_IOC_NONE`=1, `_IOC_READ`=2,
`_IOC_WRITE`=4) than ARM and x86_64 (14-bit size, `_IOC_WRITE`=1,
`_IOC_READ`=2). The I2C requests are plain numbers on every architecture.

## Caller memory

Vendor daemons pass garbage where pointers belong (the WNAP320 watchdog calls
`ioctl(fd, WDIOC_SETTIMEOUT, 10000000)`). A real driver's `copy_from_user` /
`copy_to_user` returns EFAULT for that, so libhwmock must not fault either. Every
access to caller memory -- ioctl arguments, the structures they point to
(`i2c_rdwr_ioctl_data`, the `i2c_msg` array, `i2c_smbus_ioctl_data`, the SMBus
data union, the `spi_ioc_transfer` array), every message/tx/rx buffer, and
`read()` buffers -- goes through the kernel via a pipe created for that one call:

* copy-in: `write(pipe, user, n)` then `read(pipe, local, n)`;
* copy-out: `write(pipe, local, n)` then `read(pipe, user, n)`;
* input buffers a driver would copy in (I2C write messages, SPI `tx_buf`) are
  probed the same way and discarded.

The kernel's pipe code does the user copies, so unmapped memory gives EFAULT on
both sides and read-only memory gives EFAULT for outputs. Only
`pipe2`/`pipe`/`read`/`write`/`close` are needed (all guest kernels, 2.6.x MIPS
and 4.1 ARM; MIPS o32 `pipe` returns the descriptors in v0/v1), with no signal
handler, no `/proc`, no `mincore` and no malloc. The pipe is created
close-on-exec with `pipe2(O_CLOEXEC)`; on kernels without `pipe2` (ENOSYS,
before 2.6.27) with `pipe` plus `FD_CLOEXEC`, which leaves a short window in
which a concurrent fork+exec could inherit it. Chunks are at most 4096 bytes, so an
empty pipe always takes a chunk whole (every kernel has at least one page of
pipe buffer), nothing blocks, and a short count is treated as EFAULT. The pipe is
closed before the call returns, on every path. Cost: two descriptors and a few
system calls per mocked call, two syscalls per 4 KiB of data.

Limits: a wrong pointer into memory that is mapped and accessible is read or
written like the kernel would; when a buffer faults part-way, the bytes before
the fault may already be written (as with `copy_to_user`). If the pipe cannot be
created (EMFILE, ENFILE, ...), the call fails with that errno and caller memory is
not touched.

## Console log

Every `open`, `ioctl` and `read` on a mocked descriptor writes one line to
`/dev/console` (opened per line with `O_WRONLY|O_NOCTTY`, raw `write`; if it
cannot be opened nothing is logged):

```
[hwmock] open pid=412 comm=watchdog path=/dev/watchdog
[hwmock] ioctl pid=412 comm=watchdog path=/dev/watchdog req=0x80045705
[hwmock] read pid=413 comm=gpiod path=/dev/gpio
```

`comm` comes from `prctl(PR_GET_NAME)` (no `/proc` needed). `req` is the
32-bit request as 8 lowercase hex digits. Bytes of `comm` and `path` that are
blanks, control characters or non-ASCII are written as `?`; `path` is cut at 127
bytes. Buffer contents are never logged. Rate limit: at most 4 lines per
(event, path) and 64 lines per process (counters restart in a forked child),
then silent.

## Limitations

* Only calls that go through the dynamic symbols are seen. libc-internal opens
  (`fopen`, `opendir`, `popen`, ...) and statically linked programs bypass
  libhwmock; a daemon that opens its device with `fopen()` is not helped
  (`fopen` is deliberately not interposed in this version).
* Descriptors derived from a mocked one with `dup`/`dup2`/`fcntl(F_DUPFD)` are
  not mocked. A mocked number that is replaced behind libhwmock's back
  (`dup2()` onto it, `fclose()` after `fdopen()`, a raw close followed by
  `pipe()`/`socket()`/`accept()` reusing the number) is detected: every
  `ioctl()`/`read()` on a tracked number first checks with `fstat` that it still
  refers to the `/dev/null` file opened at mock time (`st_dev`, `st_ino`,
  `st_rdev`), else the entry is dropped and the call passes through. This is
  why `dup2`/`dup3`/`fcntl` are not interposed: libc-internal closes and
  duplications would bypass them anyway. Not detected: the program's own
  `/dev/null` descriptor `dup2()`'d onto a mocked number stays mocked.
* At most 64 mocked descriptors per process; beyond that, `open()` fails with
  the original error.
* Not thread-safe and not async-signal-reentrant: the rule, descriptor and log
  tables and the 4 KiB copy buffer are plain globals without locking. The
  targeted daemons are single-threaded; concurrent calls from several threads,
  or a mocked `ioctl()`/`read()` from a signal handler that interrupts another
  one, could corrupt this state. Pass-through calls only read the tables.
* A mocked `ioctl()`/`read()` with a caller pointer needs two free descriptors
  for a moment (see "Caller memory").
* `O_TMPFILE` (Linux 3.11+) is passed without a mode argument; the old uClibc
  guests do not use it.
* Environment-replacing execs inside statically linked programs, or done with
  the raw system call, drop `LD_PRELOAD` (see "exec").
* The gpio kind is a heuristic, see above.

## Test builds

`make host` defines `HWMOCK_TEST`, which lets the environment variables
`HWMOCK_CONF` and `HWMOCK_CONSOLE` override the table and console paths and
`HWMOCK_SELF` the `LD_PRELOAD` token carried across `execve`/`execle`; in test
builds these three variables are also carried into the child's environment
(`HWMOCK_NOPIPE2` forces the `pipe` + `FD_CLOEXEC` fallback). It
compiles only for x86_64 (`arch.h` refuses it for guest architectures), and the
guest builds hard-code `/firmadyne/hwmock.conf`, `/dev/console` and
`/firmadyne/libhwmock.so` (checked by the tests).
