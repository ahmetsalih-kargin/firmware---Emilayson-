/*
 * libhwmock: LD_PRELOAD fallback for missing hardware device nodes.
 *
 * When /firmadyne/hwmock.conf exists (it is the on-switch) and open() of a
 * path listed in it fails with ENOENT, ENODEV or ENXIO, the caller gets a
 * descriptor on /dev/null instead, and ioctl()/read() on it are answered by a
 * small per-kind model (watchdog, gpio, i2c, spi, null). execve()/execle()
 * with an explicit environment keep libhwmock (only it) in LD_PRELOAD.
 * Everything else is passed straight to the kernel. See README.md.
 *
 * Built with -nostdlib: no libc headers, raw system calls only (arch.h), no
 * malloc, no division, no dlsym. Fixed-size tables, no locking: the guest
 * daemons this is meant for are single-threaded (see README.md).
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include "arch.h"

#define EXPORT __attribute__((visibility("default")))

/* errno values; identical on ARM, MIPS and x86_64 for these */
#define E_NOENT  2
#define E_NXIO   6
#define E_BADF   9
#define E_FAULT  14
#define E_NODEV  19
#define E_INVAL  22
#define E_NOTTY  25
#define E_INTR   4

/* resolved by the guest libc if it exports them (uClibc, glibc), else NULL */
extern char **__environ __attribute__((weak));
extern int *__errno_location(void) __attribute__((weak));

/* ------------------------------------------------------------ limits */

#define CONF_MAX        8192    /* bytes of hwmock.conf that are read */
#define CONF_LINE_MAX   256     /* longer lines are ignored */
#define RULES_MAX       32
#define PAT_MAX         128     /* pattern length, '*' excluded, < PAT_MAX */
#define FDS_MAX         64      /* mocked descriptors open at the same time */
#define PATH_KEEP       128     /* bytes of the opened path kept for the log */
#define LOG_PER_KEY     4       /* lines per (event, path) */
#define LOG_PER_PROC    64      /* lines per process */
#define LOG_KEYS        LOG_PER_PROC

#define I2C_MSG_MAX     8192    /* kernel i2c-dev limit per message / read */
#define I2C_NMSGS_MAX   42      /* I2C_RDWR_IOCTL_MAX_MSGS */
#define I2C_BLOCK_MAX   32      /* I2C_SMBUS_BLOCK_MAX */
#define SPI_XFER_MAX    65536u  /* per transfer */
#define SPI_TOTAL_MAX   (1u << 20)
#define SPI_READ_MAX    4096    /* spidev default bufsiz */

/* ------------------------------------------------------------ request numbers */

/* <linux/watchdog.h> */
#define WD_INFO_SIZE        40
#define WDIOC_GETSUPPORT    HW_IOR('W', 0, WD_INFO_SIZE)
#define WDIOC_GETSTATUS     HW_IOR('W', 1, 4)
#define WDIOC_GETBOOTSTATUS HW_IOR('W', 2, 4)
#define WDIOC_SETOPTIONS    HW_IOR('W', 4, 4)
#define WDIOC_KEEPALIVE     HW_IOR('W', 5, 4)
#define WDIOC_SETTIMEOUT    HW_IOWR('W', 6, 4)
#define WDIOC_GETTIMEOUT    HW_IOR('W', 7, 4)
#define WDIOC_GETTIMELEFT   HW_IOR('W', 10, 4)
#define WDIOF_SETTIMEOUT    0x0080
#define WDIOF_MAGICCLOSE    0x0100
#define WDIOF_KEEPALIVEPING 0x8000

/* <linux/i2c-dev.h>, <linux/i2c.h>: plain numbers, the same on every arch */
#define I2C_RETRIES     0x0701
#define I2C_TIMEOUT     0x0702
#define I2C_SLAVE       0x0703
#define I2C_TENBIT      0x0704
#define I2C_FUNCS       0x0705
#define I2C_SLAVE_FORCE 0x0706
#define I2C_RDWR        0x0707
#define I2C_PEC         0x0708
#define I2C_SMBUS       0x0720
#define I2C_M_RD        0x0001
/* I2C_FUNC_I2C | SMBUS_QUICK | SMBUS_BYTE | SMBUS_BYTE_DATA | SMBUS_WORD_DATA
 * | SMBUS_BLOCK_DATA | SMBUS_I2C_BLOCK */
#define HWMOCK_I2C_FUNCS 0x0F7F0001u
#define SMB_WRITE           0
#define SMB_READ            1
#define SMB_QUICK           0
#define SMB_BYTE            1
#define SMB_BYTE_DATA       2
#define SMB_WORD_DATA       3
#define SMB_PROC_CALL       4
#define SMB_BLOCK_DATA      5
#define SMB_I2C_BLOCK_BROKEN 6
#define SMB_BLOCK_PROC_CALL 7
#define SMB_I2C_BLOCK_DATA  8

/* <linux/spi/spidev.h> */
#define SPI_MAGIC               'k'
#define SPI_IOC_RD_MODE         HW_IOR(SPI_MAGIC, 1, 1)
#define SPI_IOC_WR_MODE         HW_IOW(SPI_MAGIC, 1, 1)
#define SPI_IOC_RD_LSB_FIRST    HW_IOR(SPI_MAGIC, 2, 1)
#define SPI_IOC_WR_LSB_FIRST    HW_IOW(SPI_MAGIC, 2, 1)
#define SPI_IOC_RD_BITS_PER_WORD HW_IOR(SPI_MAGIC, 3, 1)
#define SPI_IOC_WR_BITS_PER_WORD HW_IOW(SPI_MAGIC, 3, 1)
#define SPI_IOC_RD_MAX_SPEED_HZ HW_IOR(SPI_MAGIC, 4, 4)
#define SPI_IOC_WR_MAX_SPEED_HZ HW_IOW(SPI_MAGIC, 4, 4)
#define SPI_IOC_RD_MODE32       HW_IOR(SPI_MAGIC, 5, 4)
#define SPI_IOC_WR_MODE32       HW_IOW(SPI_MAGIC, 5, 4)

/* PR_GET_NAME for the comm= field (works without /proc) */
#define PR_GET_NAME 16

/* ------------------------------------------------------------ kernel structs */

struct hw_wd_info {
    uint32_t options;
    uint32_t firmware_version;
    uint8_t identity[32];
};

struct hw_i2c_msg {
    uint16_t addr;
    uint16_t flags;
    uint16_t len;
    uint8_t *buf;
};

struct hw_i2c_rdwr {
    struct hw_i2c_msg *msgs;
    uint32_t nmsgs;
};

struct hw_i2c_smbus {
    uint8_t read_write;
    uint8_t command;
    uint32_t size;
    uint8_t *data;          /* union i2c_smbus_data: byte, word or block[34] */
};

struct hw_spi_xfer {
    uint64_t tx_buf;
    uint64_t rx_buf;
    uint32_t len;
    uint32_t speed_hz;
    uint16_t delay_usecs;
    uint8_t bits_per_word;
    uint8_t cs_change;
    uint8_t tx_nbits;
    uint8_t rx_nbits;
    uint8_t word_delay_usecs;
    uint8_t pad;
};

/* compile-time layout checks */
typedef char hw_chk_wd[sizeof(struct hw_wd_info) == WD_INFO_SIZE ? 1 : -1];
typedef char hw_chk_spi[sizeof(struct hw_spi_xfer) == 32 ? 1 : -1];

/* ------------------------------------------------------------ state */

enum { K_NONE, K_WATCHDOG, K_GPIO, K_I2C, K_SPI, K_NULL };

struct rule {
    char pat[PAT_MAX];
    uint8_t len;
    uint8_t prefix;         /* pattern ended in '*' */
    uint8_t kind;
    uint8_t fill;
    uint32_t value;
    uint32_t timeout;
};

struct mfd {
    int fd;
    uint8_t kind;           /* K_NONE = free slot */
    uint8_t fill;
    uint8_t spi_lsb;
    uint8_t spi_bits;
    uint32_t value;
    uint32_t timeout;
    uint32_t spi_mode;
    uint32_t spi_speed;
    uint64_t id[3];         /* st_dev, st_ino, st_rdev of our /dev/null */
    char path[PATH_KEEP];
};

struct logkey {
    uint32_t hash;
    uint8_t event;
    uint8_t count;
};

static int g_enabled = -1;          /* -1: not looked at yet */
static struct rule g_rules[RULES_MAX];
static int g_nrules;
static char g_conf[CONF_MAX + 1];
static struct mfd g_fds[FDS_MAX];
static int g_nfds;
static struct logkey g_logkeys[LOG_KEYS];
static int g_nlogkeys;
static int g_logtotal;
static long g_logpid;

/* ------------------------------------------------------------ helpers */

static void set_errno(int e)
{
    if (__errno_location)
        *__errno_location() = e;
}

static int fail(int e)
{
    set_errno(e);
    return -1;
}

static long sys_ret(long r)
{
    if (r < 0 && r > -4096)
        return fail((int)-r);
    return r;
}

static void fill_bytes(uint8_t *d, uint32_t n, uint8_t c)
{
    uint32_t i;
    for (i = 0; i < n; i++)
        d[i] = c;
}

/* value of an environment entry "NAME=value", or NULL if it is not NAME */
static const char *env_value(const char *entry, const char *name)
{
    while (*name && *entry == *name) {
        entry++;
        name++;
    }
    return (!*name && *entry == '=') ? entry + 1 : NULL;
}

#ifdef HWMOCK_TEST
/* value of NAME in the process environment, or NULL (test builds only) */
static const char *env_get(const char *name)
{
    char **e;
    const char *v;
    if (!&__environ || !__environ)
        return NULL;
    for (e = __environ; *e; e++)
        if ((v = env_value(*e, name)) != NULL)
            return v;
    return NULL;
}
#endif

static const char *conf_path(void)
{
#ifdef HWMOCK_TEST
    const char *p = env_get("HWMOCK_CONF");
    if (p && *p)
        return p;
#endif
    return "/firmadyne/hwmock.conf";
}

static const char *console_path(void)
{
#ifdef HWMOCK_TEST
    const char *p = env_get("HWMOCK_CONSOLE");
    if (p && *p)
        return p;
#endif
    return "/dev/console";
}

/* ------------------------------------------------------------ hwmock.conf */

static int is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

static int tok_eq(const char *t, int n, const char *s)
{
    int i;
    for (i = 0; i < n; i++)
        if (t[i] != s[i])
            return 0;
    return s[n] == 0;
}

/* decimal or 0x-hex, at most 9 / 8 digits; returns 0 on a malformed number */
static int parse_num(const char *t, int n, uint32_t *out)
{
    uint32_t v = 0;
    int i = 0;
    if (n > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
        if (n - 2 > 8)
            return 0;
        for (i = 2; i < n; i++) {
            char c = t[i];
            uint32_t d;
            if (c >= '0' && c <= '9')
                d = (uint32_t)(c - '0');
            else if (c >= 'a' && c <= 'f')
                d = (uint32_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                d = (uint32_t)(c - 'A' + 10);
            else
                return 0;
            v = (v << 4) | d;
        }
    } else {
        if (n < 1 || n > 9)
            return 0;
        for (i = 0; i < n; i++) {
            if (t[i] < '0' || t[i] > '9')
                return 0;
            v = v * 10 + (uint32_t)(t[i] - '0');
        }
    }
    *out = v;
    return 1;
}

static int kind_of(const char *t, int n)
{
    if (tok_eq(t, n, "watchdog"))
        return K_WATCHDOG;
    if (tok_eq(t, n, "gpio"))
        return K_GPIO;
    if (tok_eq(t, n, "i2c"))
        return K_I2C;
    if (tok_eq(t, n, "spi"))
        return K_SPI;
    if (tok_eq(t, n, "null"))
        return K_NULL;
    return K_NONE;
}

/* one line "<pattern> <kind> [key=value ...]" (no '\n'); malformed lines are dropped */
static void parse_line(const char *s, int len)
{
    struct rule *r;             /* parsed in place, kept only if complete */
    int i = 0, field = 0;

    if (g_nrules >= RULES_MAX)
        return;
    r = &g_rules[g_nrules];
    fill_bytes((uint8_t *)r, sizeof(*r), 0);
    r->fill = 0xff;
    r->timeout = 60;

    for (;;) {
        int start, n;
        while (i < len && is_space(s[i]))
            i++;
        if (i >= len || s[i] == '#')
            break;
        start = i;
        while (i < len && !is_space(s[i]))
            i++;
        n = i - start;

        if (field == 0) {                       /* path pattern */
            int k;
            if (s[start] != '/')
                return;
            if (s[start + n - 1] == '*') {
                r->prefix = 1;
                n--;
            }
            if (n >= PAT_MAX)
                return;
            for (k = 0; k < n; k++) {
                if (s[start + k] == '*')
                    return;
                r->pat[k] = s[start + k];
            }
            r->len = (uint8_t)n;
        } else if (field == 1) {                /* kind */
            r->kind = (uint8_t)kind_of(s + start, n);
            if (r->kind == K_NONE)
                return;
        } else {                                /* key=value */
            int eq = 0;
            uint32_t v;
            while (eq < n && s[start + eq] != '=')
                eq++;
            if (eq == 0 || eq >= n - 1)
                return;
            if (!parse_num(s + start + eq + 1, n - eq - 1, &v))
                return;
            if (tok_eq(s + start, eq, "fill")) {
                if (v > 0xff)
                    return;
                r->fill = (uint8_t)v;
            } else if (tok_eq(s + start, eq, "timeout")) {
                if (v < 1 || v > 0xffff)
                    return;
                r->timeout = v;
            } else if (tok_eq(s + start, eq, "value")) {
                r->value = v;
            }                                   /* unknown keys are ignored */
        }
        field++;
    }
    if (field < 2)
        return;
    g_nrules++;
}

/* reads and parses the table; 1 if it could be opened and read (= enabled) */
static int load_conf(void)
{
    long fd, r = 0;
    int n = 0, i, start;

    fd = hw_sys3(NR_open, (long)conf_path(), HW_O_RDONLY | HW_O_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    while (n < CONF_MAX) {
        r = hw_sys3(NR_read, fd, (long)(g_conf + n), CONF_MAX - n);
        if (r == -E_INTR)
            continue;
        if (r <= 0)
            break;
        n += (int)r;
    }
    hw_sys3(NR_close, fd, 0, 0);
    if (r < 0)
        return 0;
    g_conf[n] = 0;

    for (start = 0, i = 0; i < n; i++) {
        if (g_conf[i] == '\n') {
            if (i - start < CONF_LINE_MAX)
                parse_line(g_conf + start, i - start);
            start = i + 1;
        }
    }
    /* last line without '\n': complete only if the file was not truncated */
    if (start < n && n < CONF_MAX && n - start < CONF_LINE_MAX)
        parse_line(g_conf + start, n - start);
    return 1;
}

/*
 * The table is the on-switch: FirmAE installs the library, the init wrapper and
 * /firmadyne/hwmock.conf only when the host asked for hardware mocking, and the
 * environment is not reliable (daemons exec children with a fixed environment).
 */
static int enabled(void)
{
    if (g_enabled < 0)
        g_enabled = load_conf();
    return g_enabled;
}

static const struct rule *match(const char *path)
{
    int i, k;
    for (i = 0; i < g_nrules; i++) {
        const struct rule *r = &g_rules[i];
        for (k = 0; k < r->len; k++)
            if (path[k] != r->pat[k])
                break;
        if (k == r->len && (r->prefix || path[k] == 0))
            return r;
    }
    return NULL;
}

/* ------------------------------------------------------------ console log */

static void put_str(char *b, int *n, int cap, const char *s, int max)
{
    while (*s && max-- > 0 && *n < cap) {
        char c = *s++;
        b[(*n)++] = (c <= ' ' || c >= 0x7f) ? '?' : c;
    }
}

static void put_raw(char *b, int *n, int cap, const char *s)
{
    while (*s && *n < cap)
        b[(*n)++] = *s++;
}

static void put_dec(char *b, int *n, int cap, uint32_t v)
{
    static const uint32_t p10[] = { 1000000000u, 100000000u, 10000000u, 1000000u,
                                    100000u, 10000u, 1000u, 100u, 10u, 1u };
    int i, started = 0;
    for (i = 0; i < 10; i++) {
        char d = '0';
        while (v >= p10[i]) {
            v -= p10[i];
            d++;
        }
        if ((d != '0' || started || i == 9) && *n < cap) {
            started = 1;
            b[(*n)++] = d;
        }
    }
}

static void put_hex8(char *b, int *n, int cap, uint32_t v)
{
    int sh;
    for (sh = 28; sh >= 0; sh -= 4)
        if (*n < cap)
            b[(*n)++] = "0123456789abcdef"[(v >> sh) & 0xf];
}

enum { EV_OPEN, EV_IOCTL, EV_READ };

/* "[hwmock] <event> pid=<pid> comm=<name> path=<path>[ req=0x<hex>]\n" */
static void hwlog(int ev, const char *path, uint32_t req)
{
    char line[320], comm[17];
    int n = 0, i;
    long pid, fd;
    uint32_t h = 2166136261u;
    const char *p;
    struct logkey *k = NULL;

    pid = hw_sys3(NR_getpid, 0, 0, 0);
    if (pid != g_logpid) {          /* new process (fork): fresh budget */
        g_logpid = pid;
        g_logtotal = 0;
        g_nlogkeys = 0;
    }
    if (g_logtotal >= LOG_PER_PROC)
        return;
    for (p = path; *p; p++)
        h = (h ^ (uint8_t)*p) * 16777619u;
    for (i = 0; i < g_nlogkeys; i++)
        if (g_logkeys[i].hash == h && g_logkeys[i].event == ev)
            k = &g_logkeys[i];
    if (!k) {
        if (g_nlogkeys >= LOG_KEYS)
            return;
        k = &g_logkeys[g_nlogkeys++];
        k->hash = h;
        k->event = (uint8_t)ev;
        k->count = 0;
    }
    if (k->count >= LOG_PER_KEY)
        return;
    k->count++;
    g_logtotal++;

    fill_bytes((uint8_t *)comm, sizeof(comm), 0);
    if (hw_sys3(NR_prctl, PR_GET_NAME, (long)comm, 0) < 0 || !comm[0]) {
        comm[0] = '?';
        comm[1] = 0;
    }
    comm[16] = 0;

    put_raw(line, &n, 300, "[hwmock] ");
    put_raw(line, &n, 300, ev == EV_OPEN ? "open" : ev == EV_IOCTL ? "ioctl" : "read");
    put_raw(line, &n, 300, " pid=");
    put_dec(line, &n, 300, (uint32_t)pid);
    put_raw(line, &n, 300, " comm=");
    put_str(line, &n, 300, comm, 16);
    put_raw(line, &n, 300, " path=");
    put_str(line, &n, 300, path, PATH_KEEP);
    if (ev == EV_IOCTL) {
        put_raw(line, &n, 300, " req=0x");
        put_hex8(line, &n, 300, req);
    }
    line[n++] = '\n';

    fd = hw_sys3(NR_open, (long)console_path(),
                 HW_O_WRONLY | HW_O_NOCTTY | HW_O_APPEND | HW_O_CLOEXEC, 0);
    if (fd < 0)
        return;
    hw_sys3(NR_write, fd, (long)line, n);
    hw_sys3(NR_close, fd, 0, 0);
}

/* ------------------------------------------------------------ fd table */

/*
 * A tracked number can stop meaning our /dev/null descriptor behind our back:
 * dup2()/dup3() onto it, fclose() after fdopen() or any other libc-internal or
 * raw close, followed by pipe()/socket()/accept()/dup() reusing the number.
 * Interposing every call that can create or close a descriptor is not
 * possible (libc-internal calls bypass us), so instead every ioctl()/read() on
 * a tracked number first checks with fstat that it still refers to the
 * /dev/null file recorded at mock time (st_dev, st_ino, st_rdev); otherwise
 * the entry is dropped and the call passes through. What this cannot tell
 * apart: the program's own /dev/null descriptor dup2()'d onto a mocked number
 * (it is still /dev/null, so it stays mocked).
 */
static int fd_ident(int fd, uint64_t id[3])
{
    hw_kstat st;
    long r = hw_sys3(NR_fstat64, fd, (long)&st, 0);
    if (r < 0)
        return 0;
    id[0] = (uint64_t)st.st_dev;
    id[1] = (uint64_t)st.st_ino;
    id[2] = (uint64_t)st.st_rdev;
    return 1;
}

static struct mfd *find_fd(int fd)
{
    int i;
    if (g_nfds == 0 || fd < 0)
        return NULL;
    for (i = 0; i < FDS_MAX; i++)
        if (g_fds[i].kind != K_NONE && g_fds[i].fd == fd)
            return &g_fds[i];
    return NULL;
}

static void drop_fd(struct mfd *m)
{
    m->kind = K_NONE;
    g_nfds--;
}

static void forget_fd(int fd)
{
    struct mfd *m = find_fd(fd);
    if (m)
        drop_fd(m);
}

/* tracked entry for fd, if fd still is the descriptor we created */
static struct mfd *find_live_fd(int fd)
{
    struct mfd *m = find_fd(fd);
    uint64_t id[3];
    if (!m)
        return NULL;
    if (fd_ident(fd, id) && id[0] == m->id[0] && id[1] == m->id[1] && id[2] == m->id[2])
        return m;
    drop_fd(m);
    return NULL;
}

static struct mfd *track_fd(int fd, const struct rule *r, const char *path)
{
    int i;
    struct mfd *m = NULL;
    uint64_t id[3];
    forget_fd(fd);                  /* stale entry for a reused number */
    if (!fd_ident(fd, id))
        return NULL;
    for (i = 0; i < FDS_MAX; i++)
        if (g_fds[i].kind == K_NONE) {
            m = &g_fds[i];
            break;
        }
    if (!m)
        return NULL;
    m->fd = fd;
    m->kind = r->kind;
    m->id[0] = id[0];
    m->id[1] = id[1];
    m->id[2] = id[2];
    m->fill = r->fill;
    m->value = r->value;
    m->timeout = r->timeout;
    m->spi_mode = 0;
    m->spi_lsb = 0;
    m->spi_bits = 8;
    m->spi_speed = 1000000;
    for (i = 0; i < PATH_KEEP - 1 && path[i]; i++)
        m->path[i] = path[i];
    m->path[i] = 0;
    g_nfds++;
    return m;
}

/* ------------------------------------------------------------ caller memory */

/*
 * Every access to memory the caller passed (ioctl arguments, the structures and
 * buffers they point to, read() buffers) goes through the kernel, so a bad
 * pointer gives EFAULT like a real driver's copy_from_user/copy_to_user
 * instead of a SIGSEGV inside libhwmock (vendor daemons do pass values where
 * pointers belong, e.g. ioctl(fd, WDIOC_SETTIMEOUT, 10000000)).
 *
 * Mechanism: a pipe created for the duration of one mocked call.
 *   copy-in  (read caller memory):  write(pipe, user, n)  then read(pipe, local, n)
 *   copy-out (write caller memory): write(pipe, local, n) then read(pipe, user, n)
 * The kernel's pipe_write/pipe_read do the user copies and fail with EFAULT
 * (or a short count) on unmapped memory, and on read-only memory for writes.
 * This needs only pipe/read/write/close, which every guest kernel (2.6.x MIPS,
 * 4.1 ARM) has, no signal handler, no /proc and no malloc. Chunks are at most
 * 4096 bytes (PIPE_BUF, one page: fits an empty pipe on every kernel), so
 * neither side ever blocks and writes are atomic.
 * Not detected: memory that is valid but belongs to something else (a wrong
 * pointer into mapped memory is read/written like the kernel would); after a
 * fault in the middle of a buffer the bytes before it may already be written,
 * as with copy_to_user. If the pipe cannot be created (EMFILE, ENFILE, ...)
 * the call fails with that errno and caller memory is not touched. The pipe is
 * closed before the call returns, on every path.
 */
#define UCHUNK 4096

struct uctx {
    long rd, wr;                    /* pipe ends, -1 = not created yet */
};

static uint8_t g_bounce[UCHUNK];    /* local side of chunked fills/probes */

static void uctx_close(struct uctx *c)
{
    if (c->rd >= 0) {
        hw_sys3(NR_close, c->rd, 0, 0);
        hw_sys3(NR_close, c->wr, 0, 0);
    }
    c->rd = c->wr = -1;
}

/*
 * Close-on-exec pipe, so a fork+exec in another thread cannot inherit it:
 * pipe2(O_CLOEXEC) (Linux 2.6.27+), else pipe + FD_CLOEXEC (older kernels,
 * pipe2 gives ENOSYS; a small window remains there).
 */
static int g_no_pipe2;

static long make_pipe(int fds[2])
{
    long r;
#ifdef HWMOCK_TEST
    if (env_get("HWMOCK_NOPIPE2"))
        g_no_pipe2 = 1;
#endif
    if (!g_no_pipe2) {
        r = hw_sys3(NR_pipe2, (long)fds, HW_O_CLOEXEC, 0);
        if (r != -HW_ENOSYS)
            return r;
        g_no_pipe2 = 1;
    }
    r = hw_pipe(fds);
    if (r < 0)
        return r;
    hw_sys3(NR_fcntl, fds[0], HW_F_SETFD, HW_FD_CLOEXEC);
    hw_sys3(NR_fcntl, fds[1], HW_F_SETFD, HW_FD_CLOEXEC);
    return 0;
}

/* moves n (<= UCHUNK) bytes from src to dst through the kernel; 0 or -errno */
static int ucopy_chunk(struct uctx *c, void *dst, const void *src, uint32_t n)
{
    long r;
    if (c->rd < 0) {
        int fds[2] = { -1, -1 };
        r = make_pipe(fds);
        if (r < 0)
            return (int)r;
        c->rd = fds[0];
        c->wr = fds[1];
    }
    r = hw_sys3(NR_write, c->wr, (long)src, (long)n);
    if (r >= 0 && (uint32_t)r == n) {
        r = hw_sys3(NR_read, c->rd, (long)dst, (long)n);
        if (r >= 0 && (uint32_t)r == n)
            return 0;
    }
    uctx_close(c);                  /* the pipe may hold leftovers now */
    return r < 0 ? (int)r : -E_FAULT;
}

static int ucopy(struct uctx *c, void *dst, const void *src, uint32_t n)
{
    uint32_t off = 0, k;
    int e;
    while (off < n) {
        k = n - off > UCHUNK ? UCHUNK : n - off;
        e = ucopy_chunk(c, (uint8_t *)dst + off, (const uint8_t *)src + off, k);
        if (e)
            return e;
        off += k;
    }
    return 0;
}

#define uget(c, local, user, n) ucopy((c), (local), (user), (n))
#define uput(c, user, local, n) ucopy((c), (user), (local), (n))

/* caller buffer readable? (a driver would copy it in) */
static int ucheck(struct uctx *c, const void *user, uint32_t n)
{
    uint32_t off = 0, k;
    int e;
    while (off < n) {
        k = n - off > UCHUNK ? UCHUNK : n - off;
        e = ucopy_chunk(c, g_bounce, (const uint8_t *)user + off, k);
        if (e)
            return e;
        off += k;
    }
    return 0;
}

static int ufill(struct uctx *c, void *user, uint8_t byte, uint32_t n)
{
    uint32_t off = 0, k;
    int e;
    fill_bytes(g_bounce, n < UCHUNK ? n : UCHUNK, byte);
    while (off < n) {
        k = n - off > UCHUNK ? UCHUNK : n - off;
        e = ucopy_chunk(c, (uint8_t *)user + off, g_bounce, k);
        if (e)
            return e;
        off += k;
    }
    return 0;
}

static int uput32(struct uctx *c, void *user, uint32_t v)
{
    return uput(c, user, &v, 4);
}

/* ------------------------------------------------------------ device models */

/* model functions return >= 0 or -errno */

static int wd_ioctl(struct uctx *c, struct mfd *m, uint32_t req, void *arg)
{
    static const char ident[] = "firmae-hwmock";
    int32_t v;
    int e, i;

    if (req == WDIOC_KEEPALIVE)
        return 0;
    if (req == WDIOC_GETSUPPORT) {
        struct hw_wd_info w;
        fill_bytes((uint8_t *)&w, sizeof(w), 0);
        w.options = WDIOF_SETTIMEOUT | WDIOF_MAGICCLOSE | WDIOF_KEEPALIVEPING;
        for (i = 0; ident[i]; i++)
            w.identity[i] = (uint8_t)ident[i];
        return uput(c, arg, &w, sizeof(w));
    }
    if (req == WDIOC_GETSTATUS || req == WDIOC_GETBOOTSTATUS)
        return uput32(c, arg, 0);
    if (req == WDIOC_SETOPTIONS)
        return uget(c, &v, arg, 4);
    if (req == WDIOC_SETTIMEOUT) {
        if ((e = uget(c, &v, arg, 4)) != 0)
            return e;
        if (v < 1 || v > 0xffff)
            return -E_INVAL;
        m->timeout = (uint32_t)v;
        return uput32(c, arg, m->timeout);
    }
    if (req == WDIOC_GETTIMEOUT || req == WDIOC_GETTIMELEFT)
        return uput32(c, arg, m->timeout);
    return -E_NOTTY;
}

/* heuristic only: no real GPIO driver interface is modelled */
static int gpio_ioctl(struct uctx *c, struct mfd *m, uint32_t req, void *arg)
{
    if ((HW_IOC_DIR(req) & HW_IOC_READ) && HW_IOC_SIZE(req) == 4 && arg)
        return uput32(c, arg, m->value);
    return 0;
}

static int i2c_rdwr(struct uctx *c, struct mfd *m, void *arg)
{
    struct hw_i2c_rdwr d;
    struct hw_i2c_msg msgs[I2C_NMSGS_MAX];
    uint32_t i;
    int e;

    if ((e = uget(c, &d, arg, sizeof(d))) != 0)
        return e;
    if (d.nmsgs == 0 || d.nmsgs > I2C_NMSGS_MAX || !d.msgs)
        return -E_INVAL;
    if ((e = uget(c, msgs, d.msgs, d.nmsgs * (uint32_t)sizeof(msgs[0]))) != 0)
        return e;
    for (i = 0; i < d.nmsgs; i++)
        if (msgs[i].len > I2C_MSG_MAX)
            return -E_INVAL;
    for (i = 0; i < d.nmsgs; i++)       /* write messages are copied in */
        if (!(msgs[i].flags & I2C_M_RD) && (e = ucheck(c, msgs[i].buf, msgs[i].len)) != 0)
            return e;
    for (i = 0; i < d.nmsgs; i++)
        if ((msgs[i].flags & I2C_M_RD) && (e = ufill(c, msgs[i].buf, m->fill, msgs[i].len)) != 0)
            return e;
    return (int)d.nmsgs;
}

static int i2c_smbus(struct uctx *c, struct mfd *m, void *arg)
{
    struct hw_i2c_smbus s;
    uint8_t data[2 + I2C_BLOCK_MAX];    /* union i2c_smbus_data */
    uint32_t len;
    int e, reading;

    if ((e = uget(c, &s, arg, sizeof(s))) != 0)
        return e;
    if (s.read_write != SMB_READ && s.read_write != SMB_WRITE)
        return -E_INVAL;
    if (s.size == SMB_QUICK)
        return 0;
    if (s.size > SMB_I2C_BLOCK_DATA || !s.data)
        return -E_INVAL;
    reading = s.read_write == SMB_READ || s.size == SMB_PROC_CALL || s.size == SMB_BLOCK_PROC_CALL;

    /* copy in what the kernel copies in: written data, or block[0] for I2C block reads */
    if (!reading || s.size == SMB_I2C_BLOCK_DATA) {
        if (s.size == SMB_BYTE || s.size == SMB_BYTE_DATA)
            e = uget(c, data, s.data, 1);
        else if (s.size == SMB_WORD_DATA)
            e = uget(c, data, s.data, 2);
        else if ((e = uget(c, data, s.data, 1)) == 0) {
            if (data[0] == 0 || data[0] > I2C_BLOCK_MAX)
                return -E_INVAL;
            if (!reading)
                e = uget(c, data, s.data, (uint32_t)data[0] + 1);
        }
        if (e || !reading)
            return e;
    }
    switch (s.size) {
    case SMB_BYTE:
    case SMB_BYTE_DATA:
        return uput(c, s.data, &m->fill, 1);
    case SMB_WORD_DATA:
    case SMB_PROC_CALL:
        data[0] = data[1] = m->fill;
        return uput(c, s.data, data, 2);
    case SMB_I2C_BLOCK_DATA:        /* caller asked for block[0] bytes (checked above) */
        len = data[0];
        break;
    default:                        /* block data, block proc call, broken I2C block */
        len = I2C_BLOCK_MAX;
        break;
    }
    data[0] = (uint8_t)len;
    fill_bytes(data + 1, len, m->fill);
    return uput(c, s.data, data, len + 1);
}

static int i2c_ioctl(struct uctx *c, struct mfd *m, uint32_t req, void *arg)
{
    unsigned long funcs = HWMOCK_I2C_FUNCS;
    switch (req) {
    case I2C_RETRIES:
    case I2C_TIMEOUT:
    case I2C_SLAVE:
    case I2C_SLAVE_FORCE:
    case I2C_TENBIT:
    case I2C_PEC:
        return 0;
    case I2C_FUNCS:
        return uput(c, arg, &funcs, sizeof(funcs));
    case I2C_RDWR:
        return i2c_rdwr(c, m, arg);
    case I2C_SMBUS:
        return i2c_smbus(c, m, arg);
    }
    return -E_NOTTY;
}

/* user address of a transfer's tx/rx buffer, or 0 if it does not fit a pointer */
static int xfer_ptr(uint64_t v, uint8_t **p)
{
    *p = (uint8_t *)(uintptr_t)v;
    return (uint64_t)(uintptr_t)v == v;
}

static int spi_message(struct uctx *c, struct mfd *m, uint32_t req, void *arg)
{
    uint32_t size = HW_IOC_SIZE(req), n, i, total = 0;
    struct hw_spi_xfer x;
    uint8_t *tx, *rx;
    int e, pass;

    if (HW_IOC_DIR(req) != HW_IOC_WRITE)
        return -E_NOTTY;
    if (size & 31)
        return -E_INVAL;
    n = size >> 5;
    if (n == 0)
        return 0;
    /* pass 0 validates everything (lengths, tx readable), pass 1 fills rx;
     * the transfer array is re-read (32 bytes at a time) and re-checked */
    for (pass = 0; pass < 2; pass++) {
        total = 0;
        for (i = 0; i < n; i++) {
            if ((e = uget(c, &x, (uint8_t *)arg + 32 * i, sizeof(x))) != 0)
                return e;
            if (x.len > SPI_XFER_MAX)
                return -E_INVAL;
            total += x.len;
            if (total > SPI_TOTAL_MAX)
                return -E_INVAL;
            if (!xfer_ptr(x.tx_buf, &tx) || !xfer_ptr(x.rx_buf, &rx))
                return -E_FAULT;
            if (pass == 0 && tx && (e = ucheck(c, tx, x.len)) != 0)
                return e;
            if (pass == 1 && rx && (e = ufill(c, rx, m->fill, x.len)) != 0)
                return e;
        }
    }
    return (int)total;
}

static int spi_ioctl(struct uctx *c, struct mfd *m, uint32_t req, void *arg)
{
    uint8_t b;
    uint32_t w;
    int e;

    if (HW_IOC_TYPE(req) != SPI_MAGIC)
        return -E_NOTTY;
    if (HW_IOC_NR(req) == 0)
        return spi_message(c, m, req, arg);
    switch (req) {
    case SPI_IOC_RD_MODE:
        b = (uint8_t)m->spi_mode;
        return uput(c, arg, &b, 1);
    case SPI_IOC_RD_LSB_FIRST:
        return uput(c, arg, &m->spi_lsb, 1);
    case SPI_IOC_RD_BITS_PER_WORD:
        return uput(c, arg, &m->spi_bits, 1);
    case SPI_IOC_RD_MAX_SPEED_HZ:
        return uput32(c, arg, m->spi_speed);
    case SPI_IOC_RD_MODE32:
        return uput32(c, arg, m->spi_mode);
    case SPI_IOC_WR_MODE:
    case SPI_IOC_WR_LSB_FIRST:
    case SPI_IOC_WR_BITS_PER_WORD:
        if ((e = uget(c, &b, arg, 1)) != 0)
            return e;
        if (req == SPI_IOC_WR_MODE)
            m->spi_mode = (m->spi_mode & ~0xffu) | b;
        else if (req == SPI_IOC_WR_LSB_FIRST)
            m->spi_lsb = b ? 1 : 0;
        else
            m->spi_bits = b ? b : 8;
        return 0;
    case SPI_IOC_WR_MAX_SPEED_HZ:
    case SPI_IOC_WR_MODE32:
        if ((e = uget(c, &w, arg, 4)) != 0)
            return e;
        if (req == SPI_IOC_WR_MODE32)
            m->spi_mode = w;
        else
            m->spi_speed = w;
        return 0;
    }
    return -E_NOTTY;
}

static long mock_read(struct uctx *c, struct mfd *m, void *buf, unsigned long count)
{
    uint32_t n;
    int e;
    if (count == 0)
        return 0;
    if (m->kind == K_GPIO) {
        if (count < 4)
            return 0;
        e = uput32(c, buf, m->value);
        return e ? e : 4;
    }
    n = m->kind == K_I2C ? I2C_MSG_MAX : SPI_READ_MAX;
    if (count < n)
        n = (uint32_t)count;
    e = ufill(c, buf, m->fill, n);
    return e ? e : (long)n;
}

/* ------------------------------------------------------------ interposed API */

static int do_open(const char *path, int flags, int mode)
{
    long r = hw_sys3(NR_open, (long)path, flags, mode);
    const struct rule *rule;

    if (r >= 0) {
        forget_fd((int)r);
        return (int)r;
    }
    /* fallback only: the real node is missing or has no driver behind it */
    if (path && (r == -E_NOENT || r == -E_NODEV || r == -E_NXIO) && enabled() &&
        (rule = match(path)) != NULL) {
        long m = hw_sys3(NR_open, (long)"/dev/null",
                         flags & (HW_O_ACCMODE | HW_O_NONBLOCK | HW_O_CLOEXEC), 0);
        if (m >= 0) {
            if (track_fd((int)m, rule, path)) {
                hwlog(EV_OPEN, path, 0);
                return (int)m;
            }
            hw_sys3(NR_close, m, 0, 0);
        }
    }
    return fail((int)-r);
}

EXPORT int open(const char *path, int flags, ...)
{
    int mode = 0;
    if (flags & HW_O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    return do_open(path, flags, mode);
}

EXPORT int __libc_open(const char *path, int flags, ...)
{
    int mode = 0;
    if (flags & HW_O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    return do_open(path, flags, mode);
}

EXPORT int open64(const char *path, int flags, ...)
{
    int mode = 0;
    if (flags & HW_O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    return do_open(path, flags | HW_O_LARGEFILE, mode);
}

EXPORT int ioctl(int fd, unsigned long request, ...)
{
    va_list ap;
    void *arg;
    struct mfd *m;
    struct uctx c;
    uint32_t req = (uint32_t)request;
    int r = 0;

    va_start(ap, request);
    arg = va_arg(ap, void *);
    va_end(ap);

    m = find_live_fd(fd);
    if (!m)
        return (int)sys_ret(hw_sys3(NR_ioctl, fd, (long)request, (long)arg));
    hwlog(EV_IOCTL, m->path, req);
    c.rd = c.wr = -1;
    switch (m->kind) {
    case K_WATCHDOG:
        r = wd_ioctl(&c, m, req, arg);
        break;
    case K_GPIO:
        r = gpio_ioctl(&c, m, req, arg);
        break;
    case K_I2C:
        r = i2c_ioctl(&c, m, req, arg);
        break;
    case K_SPI:
        r = spi_ioctl(&c, m, req, arg);
        break;
    }                               /* K_NULL: 0 */
    uctx_close(&c);
    return r < 0 ? fail(-r) : r;
}

EXPORT long read(int fd, void *buf, unsigned long count)
{
    struct mfd *m = find_live_fd(fd);
    struct uctx c;
    long r;

    if (!m)
        return sys_ret(hw_sys3(NR_read, fd, (long)buf, (long)count));
    hwlog(EV_READ, m->path, 0);
    if (m->kind == K_WATCHDOG || m->kind == K_NULL)     /* /dev/null: EOF */
        return sys_ret(hw_sys3(NR_read, fd, (long)buf, (long)count));
    c.rd = c.wr = -1;
    r = mock_read(&c, m, buf, count);
    uctx_close(&c);
    return r < 0 ? fail((int)-r) : r;
}

/* ------------------------------------------------------------ exec */

/*
 * Daemons such as DIR-868L's servd start children with a fixed environment
 * (execle(..., {"PATH=...", "HOME=/", NULL})), which drops LD_PRELOAD. When
 * enabled, execve() and execle() put libhwmock -- and nothing else -- back into
 * the child's LD_PRELOAD: a copy of the pointer array is built on the stack with
 * " <token>" appended to the first LD_PRELOAD entry, or "LD_PRELOAD=<token>"
 * added. The caller's array and strings are never modified. If the copy would
 * exceed its caps, the original envp is passed unchanged. execv/execvp/execl/
 * execlp use the current environment (which still has LD_PRELOAD) and are not
 * interposed; uClibc 0.9.29/0.9.32 do not export execvpe.
 */
#define EXEC_ENV_MAX    1024    /* envp entries copied */
#define EXEC_ARGS_MAX   1024    /* execle arguments */
#define PRELOAD_MAX     1024    /* bytes of the new "LD_PRELOAD=..." entry */
#define E_2BIG          7

static const char *preload_token(void)
{
#ifdef HWMOCK_TEST
    const char *p = env_get("HWMOCK_SELF");
    if (p && *p)
        return p;
#endif
    return "/firmadyne/libhwmock.so";
}

static int is_sep(char c)
{
    return c == ' ' || c == ':' || c == '\t';
}

/* does the LD_PRELOAD value list contain tok as a whole entry? */
static int has_token(const char *list, const char *tok)
{
    while (*list) {
        const char *t = tok;
        while (is_sep(*list))
            list++;
        while (*t && *list == *t) {
            list++;
            t++;
        }
        if (!*t && (!*list || is_sep(*list)))
            return 1;
        while (*list && !is_sep(*list))
            list++;
    }
    return 0;
}

static int append(char *buf, int n, int cap, const char *s)
{
    while (*s) {
        if (n >= cap - 1)
            return -1;
        buf[n++] = *s++;
    }
    buf[n] = 0;
    return n;
}

/*
 * envp with libhwmock in LD_PRELOAD: envp itself, or nenv (EXEC_ENV_MAX + 4
 * slots) pointing at the caller's strings plus pre (PRELOAD_MAX bytes).
 */
static char *const *carry_preload(char *const *envp, char **nenv, char *pre)
{
    const char *tok = preload_token(), *old = NULL, *v;
    int i, n, at = -1, len;

    for (i = 0; envp && envp[i]; i++) {
        if (i >= EXEC_ENV_MAX)
            return envp;
        if (at < 0 && (v = env_value(envp[i], "LD_PRELOAD")) != NULL) {
            at = i;
            old = v;
        }
    }
    n = i;
    if (old && has_token(old, tok))
        return envp;
    len = append(pre, 0, PRELOAD_MAX, "LD_PRELOAD=");
    if (old && *old) {
        len = append(pre, len, PRELOAD_MAX, old);
        if (len >= 0)
            len = append(pre, len, PRELOAD_MAX, " ");
    }
    if (len >= 0)
        len = append(pre, len, PRELOAD_MAX, tok);
    if (len < 0)
        return envp;
    for (i = 0; i < n; i++)
        nenv[i] = envp[i];
    if (at >= 0)
        nenv[at] = pre;
    else
        nenv[n++] = pre;
#ifdef HWMOCK_TEST
    /* host tests: the children need the test paths too */
    {
        static const char *const keep[] = { "HWMOCK_CONF", "HWMOCK_CONSOLE", "HWMOCK_SELF" };
        int k, j, found;
        for (k = 0; k < 3; k++) {
            if (!env_get(keep[k]))
                continue;
            for (found = 0, j = 0; j < n; j++)
                if (env_value(nenv[j], keep[k]))
                    found = 1;
            for (j = 0; !found && __environ[j]; j++)
                if (env_value(__environ[j], keep[k])) {
                    nenv[n++] = __environ[j];
                    found = 1;
                }
        }
    }
#endif
    nenv[n] = NULL;
    return nenv;
}

static int do_execve(const char *path, char *const argv[], char *const envp[])
{
    char *nenv[EXEC_ENV_MAX + 5];
    char pre[PRELOAD_MAX];
    char *const *env = envp;

    if (enabled())
        env = carry_preload(envp, nenv, pre);
    return (int)sys_ret(hw_sys3(NR_execve, (long)path, (long)argv, (long)env));
}

EXPORT int execve(const char *path, char *const argv[], char *const envp[])
{
    return do_execve(path, argv, envp);
}

EXPORT int execle(const char *path, const char *arg, ...)
{
    const char *argv[EXEC_ARGS_MAX + 1];
    char *const *envp;
    va_list ap;
    int i = 0;

    va_start(ap, arg);
    argv[i++] = arg;
    while (argv[i - 1]) {
        if (i > EXEC_ARGS_MAX) {
            va_end(ap);
            return fail(E_2BIG);
        }
        argv[i++] = va_arg(ap, const char *);
    }
    envp = va_arg(ap, char *const *);
    va_end(ap);
    return do_execve(path, (char *const *)argv, envp);
}

EXPORT int close(int fd)
{
    forget_fd(fd);
    return (int)sys_ret(hw_sys3(NR_close, fd, 0, 0));
}
