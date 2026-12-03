/*
 * libhwmock: per-architecture layer.
 *
 * Raw system calls (no libc), syscall numbers, open(2) flags and the ioctl
 * request encoding for the three guest ABIs (ARM EABI little endian, MIPS o32
 * big/little endian) and for x86_64 (host test builds only).
 */
#ifndef HWMOCK_ARCH_H
#define HWMOCK_ARCH_H

#include <stddef.h>
#include <stdint.h>

#if defined(HWMOCK_TEST) && !defined(__x86_64__)
#error "HWMOCK_TEST (path overrides) is for host test builds only"
#endif

/* ------------------------------------------------------------ syscalls */

/*
 * Kernel UAPI headers only (struct stat layouts, syscall numbers to check our
 * own copies against); they declare no functions and pull in no libc symbols.
 */
#include <asm/stat.h>
#include <asm/unistd.h>

#if defined(__arm__)

#define NR_read     3
#define NR_write    4
#define NR_open     5
#define NR_close    6
#define NR_execve   11
#define NR_getpid   20
#define NR_pipe     42
#define NR_ioctl    54
#define NR_fcntl    55
#define NR_prctl    172
#define NR_fstat64  197
#define NR_pipe2    359
#define HW_ENOSYS   38

/* ARM EABI: number in r7, args in r0..r2, "svc 0", result (-errno) in r0.
 * A restarted syscall re-executes "svc" with r7 still holding the number. */
static inline long hw_sys3(long nr, long a, long b, long c)
{
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r7 __asm__("r7") = nr;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}

#elif defined(__mips__)

#if !defined(_MIPS_SIM) || _MIPS_SIM != _ABIO32
#error "only the MIPS o32 ABI is supported"
#endif

#define NR_read     4003
#define NR_write    4004
#define NR_open     4005
#define NR_close    4006
#define NR_execve   4011
#define NR_getpid   4020
#define NR_pipe     4042
#define NR_ioctl    4054
#define NR_fcntl    4055
#define NR_prctl    4192
#define NR_fstat64  4215
#define NR_pipe2    4328
#define HW_ENOSYS   89

/*
 * MIPS o32: number in v0, args in a0..a2, "syscall"; a3 != 0 flags an error
 * and v0 then holds the positive errno (returned here as -errno).
 * Syscall restart: kernels before 2.6.36 restart an interrupted syscall by
 * moving the PC back by 8 bytes, i.e. re-running the instruction before
 * "syscall", which must therefore load v0 with the number. So "li $2, nr"
 * sits right before "syscall" inside the asm, in a .set noreorder region where
 * nothing can be scheduled between them (like glibc/uClibc). A macro, so that
 * nr is always an immediate; the arguments are evaluated before the register
 * variables are set, so calls in them cannot clobber a0..a2.
 */
#define HW_MIPS_CLOBBERS "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", \
                         "$15", "$24", "$25", "hi", "lo", "memory"
#define hw_sys3(nr, a, b, c) __extension__ ({                                   \
    long t0_ = (long)(a), t1_ = (long)(b), t2_ = (long)(c);                    \
    register long v0_ __asm__("$2");                                           \
    register long a0_ __asm__("$4") = t0_;                                      \
    register long a1_ __asm__("$5") = t1_;                                      \
    register long a2_ __asm__("$6") = t2_;                                      \
    register long a3_ __asm__("$7");                                            \
    __asm__ volatile(".set push\n\t.set noreorder\n\tli $2, %[n]\n\tsyscall\n\t.set pop" \
                     : "=r"(v0_), "=r"(a3_)                                     \
                     : [n] "i"(nr), "r"(a0_), "r"(a1_), "r"(a2_)               \
                     : HW_MIPS_CLOBBERS);                                       \
    a3_ ? -v0_ : v0_; })

/* MIPS o32 pipe(2) returns the two descriptors in v0 and v1, not in memory */
static inline long hw_pipe(int fds[2])
{
    register long v0 __asm__("$2");
    register long v1 __asm__("$3");
    register long a3 __asm__("$7");
    __asm__ volatile(".set push\n\t.set noreorder\n\tli $2, %[n]\n\tsyscall\n\t.set pop"
                     : "=r"(v0), "=r"(v1), "=r"(a3)
                     : [n] "i"(NR_pipe)
                     : "$1", "$4", "$5", "$6", "$8", "$9", "$10", "$11", "$12", "$13",
                       "$14", "$15", "$24", "$25", "hi", "lo", "memory");
    if (a3)
        return -v0;
    fds[0] = (int)v0;
    fds[1] = (int)v1;
    return 0;
}

#elif defined(__x86_64__)

#define NR_read     0
#define NR_write    1
#define NR_open     2
#define NR_close    3
#define NR_fstat64  5           /* fstat: struct stat is already 64-bit */
#define NR_ioctl    16
#define NR_pipe     22
#define NR_getpid   39
#define NR_execve   59
#define NR_fcntl    72
#define NR_prctl    157
#define NR_pipe2    293
#define HW_ENOSYS   38

static inline long hw_sys3(long nr, long a, long b, long c)
{
    long ret;
    register long rdi __asm__("rdi") = a;
    register long rsi __asm__("rsi") = b;
    register long rdx __asm__("rdx") = c;
    __asm__ volatile("syscall" : "=a"(ret) : "0"(nr), "r"(rdi), "r"(rsi), "r"(rdx)
                     : "rcx", "r11", "memory");
    return ret;
}

#else
#error "unsupported architecture (armel, mipseb, mipsel, x86_64 host tests)"
#endif

#if !defined(__mips__)
/* pipe(2) storing both descriptors in fds[]; 0 or -errno */
static inline long hw_pipe(int fds[2])
{
    return hw_sys3(NR_pipe, (long)fds, 0, 0);
}
#endif

/* our syscall numbers must agree with the kernel headers */
#define HW_NR_CHECK(ours, uapi) typedef char hw_chk_##uapi[(ours) == (uapi) ? 1 : -1]
HW_NR_CHECK(NR_read, __NR_read);
HW_NR_CHECK(NR_write, __NR_write);
HW_NR_CHECK(NR_open, __NR_open);
HW_NR_CHECK(NR_close, __NR_close);
HW_NR_CHECK(NR_execve, __NR_execve);
HW_NR_CHECK(NR_getpid, __NR_getpid);
HW_NR_CHECK(NR_pipe, __NR_pipe);
HW_NR_CHECK(NR_ioctl, __NR_ioctl);
HW_NR_CHECK(NR_fcntl, __NR_fcntl);
HW_NR_CHECK(NR_prctl, __NR_prctl);
HW_NR_CHECK(NR_pipe2, __NR_pipe2);
#if defined(__x86_64__)
HW_NR_CHECK(NR_fstat64, __NR_fstat);
typedef struct stat hw_kstat;
#else
HW_NR_CHECK(NR_fstat64, __NR_fstat64);
typedef struct stat64 hw_kstat;   /* ARM EABI / MIPS o32 layouts from <asm/stat.h> */
#endif

#define HW_F_SETFD      2
#define HW_FD_CLOEXEC   1

/* ------------------------------------------------------------ open flags */

#define HW_O_ACCMODE    3
#define HW_O_RDONLY     0
#define HW_O_WRONLY     1

#if defined(__mips__)
#define HW_O_APPEND     0x0008
#define HW_O_NONBLOCK   0x0080
#define HW_O_CREAT      0x0100
#define HW_O_NOCTTY     0x0800
#define HW_O_LARGEFILE  0x2000
#define HW_O_CLOEXEC    0x80000
#else
#define HW_O_CREAT      0100
#define HW_O_NOCTTY     0400
#define HW_O_APPEND     02000
#define HW_O_NONBLOCK   04000
#define HW_O_CLOEXEC    02000000
#if defined(__arm__)
#define HW_O_LARGEFILE  0400000
#else
#define HW_O_LARGEFILE  0           /* 64-bit: always large */
#endif
#endif

/* ------------------------------------------------------------ ioctl encoding */

#if defined(__mips__)
#define HW_IOC_SIZEBITS 13
#define HW_IOC_DIRBITS  3
#define HW_IOC_NONE     1u
#define HW_IOC_READ     2u
#define HW_IOC_WRITE    4u
#else
#define HW_IOC_SIZEBITS 14
#define HW_IOC_DIRBITS  2
#define HW_IOC_NONE     0u
#define HW_IOC_READ     2u
#define HW_IOC_WRITE    1u
#endif

#define HW_IOC_SIZESHIFT 16
#define HW_IOC_DIRSHIFT  (HW_IOC_SIZESHIFT + HW_IOC_SIZEBITS)
#define HW_IOC_SIZEMASK  ((1u << HW_IOC_SIZEBITS) - 1)
#define HW_IOC_DIRMASK   ((1u << HW_IOC_DIRBITS) - 1)

#define HW_IOC(dir, type, nr, size) \
    ((uint32_t)(((uint32_t)(dir) << HW_IOC_DIRSHIFT) | ((uint32_t)(size) << HW_IOC_SIZESHIFT) | \
                ((uint32_t)(type) << 8) | (uint32_t)(nr)))
#define HW_IOR(type, nr, size)  HW_IOC(HW_IOC_READ, type, nr, size)
#define HW_IOW(type, nr, size)  HW_IOC(HW_IOC_WRITE, type, nr, size)
#define HW_IOWR(type, nr, size) HW_IOC(HW_IOC_READ | HW_IOC_WRITE, type, nr, size)

#define HW_IOC_DIR(r)   (((r) >> HW_IOC_DIRSHIFT) & HW_IOC_DIRMASK)
#define HW_IOC_TYPE(r)  (((r) >> 8) & 0xffu)
#define HW_IOC_NR(r)    ((r) & 0xffu)
#define HW_IOC_SIZE(r)  (((r) >> HW_IOC_SIZESHIFT) & HW_IOC_SIZEMASK)

#endif /* HWMOCK_ARCH_H */
