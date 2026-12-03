/*
 * Test driver for libhwmock (tests/unit/test_libhwmock.py), run on the x86_64
 * host under LD_PRELOAD=libhwmock.so.host. Uses the kernel UAPI headers, so the
 * request numbers checked here are the real ones, not libhwmock's copies.
 *
 *   hwmock_driver <scenario> <path> [n]
 *
 * Prints "key=value" lines; results of calls as "key=<ret>/<errno>".
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/i2c.h>
#include <linux/i2c-dev.h>
#include <linux/spi/spidev.h>
#include <linux/watchdog.h>

static void res(const char *key, long r)
{
    printf("%s=%ld/%d\n", key, r, r < 0 ? errno : 0);
}

#define R(key, expr) do { long r_; errno = 0; r_ = (long)(expr); res(key, r_); } while (0)

static void hex(const char *key, const uint8_t *b, size_t n)
{
    size_t i;
    printf("%s=", key);
    for (i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static int all_eq(const uint8_t *b, size_t n, uint8_t c)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (b[i] != c)
            return 0;
    return 1;
}

static void s_open(const char *p, int use64)
{
    int fd;
    errno = 0;
    fd = use64 ? open64(p, O_RDWR) : open(p, O_RDWR);
    res("open", fd);
    if (fd >= 0) {
        R("ioctl", ioctl(fd, WDIOC_KEEPALIVE, 0));
        R("close", close(fd));
    }
}

static void s_creat(const char *p)
{
    int fd;
    errno = 0;
    fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0640);
    res("creat", fd);
    if (fd >= 0)
        close(fd);
}

static void s_watchdog(const char *p)
{
    struct watchdog_info wi;
    int fd, v;
    char b[4];

    errno = 0;
    fd = open(p, O_WRONLY);
    res("open", fd);
    memset(&wi, 0xaa, sizeof(wi));
    R("getsupport", ioctl(fd, WDIOC_GETSUPPORT, &wi));
    printf("options=0x%x\nfirmware_version=%u\nidentity=%.32s\n", wi.options,
           wi.firmware_version, (char *)wi.identity);
    printf("identity_tail_zero=%d\n", all_eq(wi.identity + 13, 32 - 13, 0));
    v = -1; R("getstatus", ioctl(fd, WDIOC_GETSTATUS, &v)); printf("getstatus.v=%d\n", v);
    v = -1; R("getbootstatus", ioctl(fd, WDIOC_GETBOOTSTATUS, &v)); printf("getbootstatus.v=%d\n", v);
    R("keepalive", ioctl(fd, WDIOC_KEEPALIVE, 0));
    v = WDIOS_ENABLECARD; R("setoptions", ioctl(fd, WDIOC_SETOPTIONS, &v));
    v = -1; R("gettimeout", ioctl(fd, WDIOC_GETTIMEOUT, &v)); printf("gettimeout.v=%d\n", v);
    v = 30; R("settimeout", ioctl(fd, WDIOC_SETTIMEOUT, &v)); printf("settimeout.v=%d\n", v);
    v = -1; R("gettimeout2", ioctl(fd, WDIOC_GETTIMEOUT, &v)); printf("gettimeout2.v=%d\n", v);
    v = -1; R("gettimeleft", ioctl(fd, WDIOC_GETTIMELEFT, &v)); printf("gettimeleft.v=%d\n", v);
    v = 0; R("settimeout0", ioctl(fd, WDIOC_SETTIMEOUT, &v));
    R("gettemp", ioctl(fd, WDIOC_GETTEMP, &v));
    R("getsupport_null", ioctl(fd, WDIOC_GETSUPPORT, NULL));
    R("write", write(fd, "V", 1));
    R("read", read(fd, b, sizeof(b)));
    R("close", close(fd));
    R("ioctl_after_close", ioctl(fd, WDIOC_KEEPALIVE, 0));
}

static void s_gpio(const char *p)
{
    uint32_t v;
    uint8_t buf[8];
    int fd;

    errno = 0;
    fd = open(p, O_RDWR);
    res("open", fd);
    v = 0xdeadbeef; R("ior4", ioctl(fd, _IOR('G', 1, int), &v)); printf("ior4.v=0x%x\n", v);
    v = 0xdeadbeef; R("iow4", ioctl(fd, _IOW('G', 2, int), &v)); printf("iow4.v=0x%x\n", v);
    v = 0xdeadbeef; R("legacy", ioctl(fd, 0x1234, &v)); printf("legacy.v=0x%x\n", v);
    R("ior4_null", ioctl(fd, _IOR('G', 1, int), NULL));
    memset(buf, 0xaa, sizeof(buf));
    R("read8", read(fd, buf, 8));
    memcpy(&v, buf, 4);
    printf("read8.v=0x%x\n", v);
    hex("read8.tail", buf + 4, 4);
    R("read2", read(fd, buf, 2));
    R("close", close(fd));
}

static void s_i2c(const char *p)
{
    static uint8_t big[8193 + 16];
    static struct i2c_msg many[43];
    uint8_t w[2] = { 0x00, 0x01 }, r[4], buf[16];
    struct i2c_msg msgs[2];
    struct i2c_rdwr_ioctl_data d;
    union i2c_smbus_data data;
    struct i2c_smbus_ioctl_data a;
    unsigned long funcs = 0;
    int fd, i;

    errno = 0;
    fd = open(p, O_RDWR);
    res("open", fd);
    R("slave", ioctl(fd, I2C_SLAVE, 0x50));
    R("slave_force", ioctl(fd, I2C_SLAVE_FORCE, 0x50));
    R("tenbit", ioctl(fd, I2C_TENBIT, 0));
    R("pec", ioctl(fd, I2C_PEC, 1));
    R("retries", ioctl(fd, I2C_RETRIES, 3));
    R("timeout", ioctl(fd, I2C_TIMEOUT, 10));
    R("funcs", ioctl(fd, I2C_FUNCS, &funcs));
    printf("funcs.v=0x%lx\n", funcs);

    memset(r, 0, sizeof(r));
    msgs[0].addr = 0x50; msgs[0].flags = 0; msgs[0].len = 2; msgs[0].buf = w;
    msgs[1].addr = 0x50; msgs[1].flags = I2C_M_RD; msgs[1].len = 4; msgs[1].buf = r;
    d.msgs = msgs; d.nmsgs = 2;
    R("rdwr", ioctl(fd, I2C_RDWR, &d));
    hex("rdwr.r", r, 4);
    hex("rdwr.w", w, 2);
    for (i = 0; i < 43; i++) {
        many[i].addr = 0x50; many[i].flags = I2C_M_RD; many[i].len = 1; many[i].buf = big;
    }
    d.msgs = many; d.nmsgs = 43;
    R("rdwr_43", ioctl(fd, I2C_RDWR, &d));
    d.nmsgs = 42;
    R("rdwr_42", ioctl(fd, I2C_RDWR, &d));
    d.nmsgs = 0;
    R("rdwr_0", ioctl(fd, I2C_RDWR, &d));
    R("rdwr_null", ioctl(fd, I2C_RDWR, NULL));
    memset(big, 0x11, sizeof(big));
    msgs[1].buf = big; msgs[1].len = 8193; d.msgs = msgs; d.nmsgs = 2;
    R("rdwr_8193", ioctl(fd, I2C_RDWR, &d));
    printf("rdwr_8193.untouched=%d\n", all_eq(big, sizeof(big), 0x11));
    msgs[1].len = 8192;
    R("rdwr_8192", ioctl(fd, I2C_RDWR, &d));
    printf("rdwr_8192.filled=%d\n", all_eq(big, 8192, 0xff) && big[8192] == 0x11);
    msgs[1].buf = NULL; msgs[1].len = 4;
    R("rdwr_nullbuf", ioctl(fd, I2C_RDWR, &d));

    memset(&data, 0x11, sizeof(data));
    a.read_write = I2C_SMBUS_READ; a.command = 0x10; a.size = I2C_SMBUS_BYTE_DATA; a.data = &data;
    R("smb_byte", ioctl(fd, I2C_SMBUS, &a)); printf("smb_byte.v=0x%x\n", data.byte);
    memset(&data, 0x11, sizeof(data));
    a.size = I2C_SMBUS_WORD_DATA;
    R("smb_word", ioctl(fd, I2C_SMBUS, &a)); printf("smb_word.v=0x%x\n", data.word);
    memset(&data, 0x11, sizeof(data));
    a.size = I2C_SMBUS_BLOCK_DATA;
    R("smb_block", ioctl(fd, I2C_SMBUS, &a));
    printf("smb_block.len=%d\nsmb_block.filled=%d\nsmb_block.after=0x%x\n", data.block[0],
           all_eq(data.block + 1, 32, 0xff), data.block[33]);
    memset(&data, 0x11, sizeof(data));
    data.block[0] = 5;
    a.size = I2C_SMBUS_I2C_BLOCK_DATA;
    R("smb_i2cblock", ioctl(fd, I2C_SMBUS, &a));
    printf("smb_i2cblock.len=%d\nsmb_i2cblock.filled=%d\nsmb_i2cblock.after=0x%x\n",
           data.block[0], all_eq(data.block + 1, 5, 0xff), data.block[6]);
    data.block[0] = 33;
    R("smb_i2cblock_33", ioctl(fd, I2C_SMBUS, &a));
    memset(&data, 0x11, sizeof(data));
    a.read_write = I2C_SMBUS_WRITE; a.size = I2C_SMBUS_BYTE_DATA;
    R("smb_write", ioctl(fd, I2C_SMBUS, &a)); printf("smb_write.v=0x%x\n", data.byte);
    a.size = I2C_SMBUS_QUICK; a.data = NULL;
    R("smb_quick", ioctl(fd, I2C_SMBUS, &a));
    a.read_write = I2C_SMBUS_READ; a.size = I2C_SMBUS_BYTE;
    R("smb_nulldata", ioctl(fd, I2C_SMBUS, &a));
    a.data = &data; a.size = 9;
    R("smb_badsize", ioctl(fd, I2C_SMBUS, &a));
    a.size = I2C_SMBUS_BYTE; a.read_write = 2;
    R("smb_badrw", ioctl(fd, I2C_SMBUS, &a));
    R("unknown", ioctl(fd, 0x0799, 0));

    memset(buf, 0, sizeof(buf));
    R("read16", read(fd, buf, 16));
    printf("read16.filled=%d\n", all_eq(buf, 16, 0xff));
    R("read_big", read(fd, big, sizeof(big)));
    R("close", close(fd));
}

static void s_spi(const char *p)
{
    static struct spi_ioc_transfer t17[17];
    struct spi_ioc_transfer t[2];
    uint8_t tx[3] = { 1, 2, 3 }, rx[8], m8, buf[16], *bigrx;
    uint32_t m32;
    int fd, i;

    errno = 0;
    fd = open(p, O_RDWR);
    res("open", fd);
    m8 = 3; R("wr_mode", ioctl(fd, SPI_IOC_WR_MODE, &m8));
    m8 = 0; R("rd_mode", ioctl(fd, SPI_IOC_RD_MODE, &m8)); printf("rd_mode.v=%d\n", m8);
    m32 = 0x123; R("wr_mode32", ioctl(fd, SPI_IOC_WR_MODE32, &m32));
    m32 = 0; R("rd_mode32", ioctl(fd, SPI_IOC_RD_MODE32, &m32)); printf("rd_mode32.v=0x%x\n", m32);
    m8 = 1; R("wr_lsb", ioctl(fd, SPI_IOC_WR_LSB_FIRST, &m8));
    m8 = 0; R("rd_lsb", ioctl(fd, SPI_IOC_RD_LSB_FIRST, &m8)); printf("rd_lsb.v=%d\n", m8);
    m8 = 0; R("rd_bits0", ioctl(fd, SPI_IOC_RD_BITS_PER_WORD, &m8)); printf("rd_bits0.v=%d\n", m8);
    m8 = 16; R("wr_bits", ioctl(fd, SPI_IOC_WR_BITS_PER_WORD, &m8));
    m8 = 0; R("rd_bits", ioctl(fd, SPI_IOC_RD_BITS_PER_WORD, &m8)); printf("rd_bits.v=%d\n", m8);
    m32 = 2000000; R("wr_speed", ioctl(fd, SPI_IOC_WR_MAX_SPEED_HZ, &m32));
    m32 = 0; R("rd_speed", ioctl(fd, SPI_IOC_RD_MAX_SPEED_HZ, &m32)); printf("rd_speed.v=%u\n", m32);
    R("rd_mode_null", ioctl(fd, SPI_IOC_RD_MODE, NULL));

    memset(t, 0, sizeof(t));
    memset(rx, 0, sizeof(rx));
    t[0].tx_buf = (uintptr_t)tx; t[0].len = 3;
    t[1].rx_buf = (uintptr_t)rx; t[1].len = 8;
    R("msg2", ioctl(fd, SPI_IOC_MESSAGE(2), t));
    hex("msg2.rx", rx, 8);
    hex("msg2.tx", tx, 3);
    bigrx = malloc(65537);
    memset(bigrx, 0x11, 65537);
    t[1].rx_buf = (uintptr_t)bigrx; t[1].len = 65537;
    R("msg_65537", ioctl(fd, SPI_IOC_MESSAGE(2), t));
    printf("msg_65537.untouched=%d\n", all_eq(bigrx, 65537, 0x11));
    t[1].len = 65536;
    R("msg_65536", ioctl(fd, SPI_IOC_MESSAGE(2), t));
    printf("msg_65536.filled=%d\n",
           bigrx[0] == rx[0] && all_eq(bigrx, 65536, rx[0]) && bigrx[65536] == 0x11);
    memset(t17, 0, sizeof(t17));
    for (i = 0; i < 17; i++)
        t17[i].len = 65536;
    R("msg_17x64k", ioctl(fd, SPI_IOC_MESSAGE(17), t17));
    R("msg_16x64k", ioctl(fd, SPI_IOC_MESSAGE(16), t17));
    R("msg_oddsize", ioctl(fd, _IOC(_IOC_WRITE, SPI_IOC_MAGIC, 0, 33), t));
    R("msg_readdir", ioctl(fd, _IOC(_IOC_READ, SPI_IOC_MAGIC, 0, 32), t));
    R("msg_0", ioctl(fd, SPI_IOC_MESSAGE(0), t));
    R("msg_null", ioctl(fd, SPI_IOC_MESSAGE(1), NULL));
    R("unknown", ioctl(fd, _IOR(SPI_IOC_MAGIC, 9, uint32_t), &m32));
    R("othermagic", ioctl(fd, _IOR('x', 1, uint32_t), &m32));
    memset(buf, 0, sizeof(buf));
    R("read16", read(fd, buf, 16));
    hex("read16.v", buf, 16);
    R("close", close(fd));
    free(bigrx);
}

static void s_null(const char *p)
{
    int fd, v = 7;
    char b[4];
    errno = 0;
    fd = open(p, O_RDONLY);
    res("open", fd);
    R("tcgets", ioctl(fd, 0x5401, &v));
    R("keepalive", ioctl(fd, WDIOC_KEEPALIVE, 0));
    R("read", read(fd, b, 4));
    R("close", close(fd));
}

/* fd numbers reused after close(): no longer mocked */
static void s_reuse(const char *p)
{
    int fd, fd2;
    uint8_t b[4];

    errno = 0;
    fd = open(p, O_RDWR);
    res("open", fd);
    R("close", close(fd));
    fd2 = open("/dev/zero", O_RDONLY);
    printf("same_fd=%d\n", fd2 == fd);
    R("ioctl_reused", ioctl(fd2, WDIOC_KEEPALIVE, 0));
    memset(b, 0xaa, sizeof(b));
    R("read_reused", read(fd2, b, 4));
    hex("read_reused.v", b, 4);
    close(fd2);
    /* closed behind libhwmock's back (like fclose); the next open() forgets it */
    fd = open(p, O_RDWR);
    res("open2", fd);
    syscall(SYS_close, fd);
    fd2 = open("/dev/zero", O_RDONLY);
    printf("same_fd2=%d\n", fd2 == fd);
    R("ioctl_reused2", ioctl(fd2, WDIOC_KEEPALIVE, 0));
    close(fd2);
}

static int count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *e;
    int n = 0;
    if (!d)
        return -1;
    while ((e = readdir(d)) != NULL)
        if (e->d_name[0] != '.')
            n++;
    closedir(d);
    return n;
}

static int mapped(void *p)
{
    unsigned char v;
    void *page = (void *)((uintptr_t)p & ~(uintptr_t)4095);
    return mincore(page, 4096, &v) == 0;
}

/*
 * Bad pointers for every kind (prefix p: <p>watchdog, <p>gpio, <p>i2c, <p>spi).
 * "bad.*" keys must give -1/EFAULT, "ok.*" keys must succeed.
 */
static void s_badptr(const char *p)
{
    char path[512];
    void *bad[3], *ro, *unm;
    const char *bn[3] = { "989680", "one", "unmapped" };
    int wd, gp, ic, sp, i, before, after;
    char key[64];
    struct i2c_msg msg;
    struct i2c_rdwr_ioctl_data d;
    struct i2c_smbus_ioctl_data a;
    struct spi_ioc_transfer t;
    uint8_t buf[16], *big, *two;
    int v;

    ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    /* two pages, the second one unmapped: two[4094..4095] valid, then a hole */
    two = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unm = two + 4096;
    munmap(unm, 4096);
    bad[0] = (void *)0x989680;
    bad[1] = (void *)1;
    bad[2] = unm;
    printf("bad_unmapped=%d\n", !mapped(bad[0]) && !mapped(bad[1]) && !mapped(bad[2]));

    before = count_fds();
    snprintf(path, sizeof(path), "%swatchdog", p); wd = open(path, O_RDWR);
    snprintf(path, sizeof(path), "%sgpio", p); gp = open(path, O_RDWR);
    snprintf(path, sizeof(path), "%si2c", p); ic = open(path, O_RDWR);
    snprintf(path, sizeof(path), "%sspi", p); sp = open(path, O_RDWR);
    printf("opened=%d\n", wd >= 0 && gp >= 0 && ic >= 0 && sp >= 0);

#define K(fmt) (snprintf(key, sizeof(key), fmt, bn[i]), key)
    for (i = 0; i < 3; i++) {
        void *b = bad[i];
        /* the WNAP320 watchdog case: a value where a pointer belongs */
        R(K("bad.wd_settimeout.%s"), ioctl(wd, WDIOC_SETTIMEOUT, b));
        R(K("bad.wd_getsupport.%s"), ioctl(wd, WDIOC_GETSUPPORT, b));
        R(K("bad.wd_getstatus.%s"), ioctl(wd, WDIOC_GETSTATUS, b));
        R(K("bad.wd_getbootstatus.%s"), ioctl(wd, WDIOC_GETBOOTSTATUS, b));
        R(K("bad.wd_setoptions.%s"), ioctl(wd, WDIOC_SETOPTIONS, b));
        R(K("bad.wd_gettimeout.%s"), ioctl(wd, WDIOC_GETTIMEOUT, b));
        R(K("bad.wd_gettimeleft.%s"), ioctl(wd, WDIOC_GETTIMELEFT, b));
        R(K("bad.gpio_ior.%s"), ioctl(gp, _IOR('G', 1, int), b));
        R(K("bad.gpio_read.%s"), read(gp, b, 4));
        R(K("bad.i2c_funcs.%s"), ioctl(ic, I2C_FUNCS, b));
        R(K("bad.i2c_rdwr.%s"), ioctl(ic, I2C_RDWR, b));
        d.msgs = b; d.nmsgs = 1;
        R(K("bad.i2c_rdwr_msgs.%s"), ioctl(ic, I2C_RDWR, &d));
        msg.addr = 0x50; msg.flags = I2C_M_RD; msg.len = 4; msg.buf = b;
        d.msgs = &msg;
        R(K("bad.i2c_rdwr_rbuf.%s"), ioctl(ic, I2C_RDWR, &d));
        msg.flags = 0;
        R(K("bad.i2c_rdwr_wbuf.%s"), ioctl(ic, I2C_RDWR, &d));
        R(K("bad.i2c_smbus.%s"), ioctl(ic, I2C_SMBUS, b));
        a.read_write = I2C_SMBUS_READ; a.command = 0; a.size = I2C_SMBUS_WORD_DATA; a.data = b;
        R(K("bad.i2c_smbus_rdata.%s"), ioctl(ic, I2C_SMBUS, &a));
        a.read_write = I2C_SMBUS_WRITE;
        R(K("bad.i2c_smbus_wdata.%s"), ioctl(ic, I2C_SMBUS, &a));
        a.read_write = I2C_SMBUS_READ; a.size = I2C_SMBUS_I2C_BLOCK_DATA;
        R(K("bad.i2c_smbus_i2cblock.%s"), ioctl(ic, I2C_SMBUS, &a));
        R(K("bad.i2c_read.%s"), read(ic, b, 16));
        R(K("bad.spi_rd_mode.%s"), ioctl(sp, SPI_IOC_RD_MODE, b));
        R(K("bad.spi_wr_mode.%s"), ioctl(sp, SPI_IOC_WR_MODE, b));
        R(K("bad.spi_rd_speed.%s"), ioctl(sp, SPI_IOC_RD_MAX_SPEED_HZ, b));
        R(K("bad.spi_wr_speed.%s"), ioctl(sp, SPI_IOC_WR_MAX_SPEED_HZ, b));
        R(K("bad.spi_msg.%s"), ioctl(sp, SPI_IOC_MESSAGE(1), b));
        memset(&t, 0, sizeof(t));
        t.rx_buf = (uintptr_t)b; t.len = 4;
        R(K("bad.spi_msg_rx.%s"), ioctl(sp, SPI_IOC_MESSAGE(1), &t));
        t.rx_buf = 0; t.tx_buf = (uintptr_t)b;
        R(K("bad.spi_msg_tx.%s"), ioctl(sp, SPI_IOC_MESSAGE(1), &t));
        R(K("bad.spi_read.%s"), read(sp, b, 16));
    }
#undef K

    /* read-only page: outputs fault, inputs work */
    R("bad.ro.wd_getsupport", ioctl(wd, WDIOC_GETSUPPORT, ro));
    R("bad.ro.wd_getstatus", ioctl(wd, WDIOC_GETSTATUS, ro));
    R("bad.ro.wd_gettimeout", ioctl(wd, WDIOC_GETTIMEOUT, ro));
    R("ok.ro.wd_setoptions", ioctl(wd, WDIOC_SETOPTIONS, ro));
    R("bad.ro.gpio_ior", ioctl(gp, _IOR('G', 1, int), ro));
    R("bad.ro.gpio_read", read(gp, ro, 4));
    R("bad.ro.i2c_funcs", ioctl(ic, I2C_FUNCS, ro));
    msg.flags = I2C_M_RD; msg.buf = ro; d.msgs = &msg; d.nmsgs = 1;
    R("bad.ro.i2c_rdwr_rbuf", ioctl(ic, I2C_RDWR, &d));
    msg.flags = 0;
    R("ok.ro.i2c_rdwr_wbuf", ioctl(ic, I2C_RDWR, &d));
    a.read_write = I2C_SMBUS_READ; a.size = I2C_SMBUS_BYTE_DATA; a.data = ro;
    R("bad.ro.i2c_smbus_rdata", ioctl(ic, I2C_SMBUS, &a));
    a.read_write = I2C_SMBUS_WRITE;
    R("ok.ro.i2c_smbus_wdata", ioctl(ic, I2C_SMBUS, &a));
    R("bad.ro.i2c_read", read(ic, ro, 16));
    R("bad.ro.spi_rd_mode", ioctl(sp, SPI_IOC_RD_MODE, ro));
    R("ok.ro.spi_wr_mode", ioctl(sp, SPI_IOC_WR_MODE, ro));
    memset(&t, 0, sizeof(t));
    t.rx_buf = (uintptr_t)ro; t.len = 4;
    R("bad.ro.spi_msg_rx", ioctl(sp, SPI_IOC_MESSAGE(1), &t));
    t.rx_buf = 0; t.tx_buf = (uintptr_t)ro;
    R("ok.ro.spi_msg_tx", ioctl(sp, SPI_IOC_MESSAGE(1), &t));
    R("bad.ro.spi_read", read(sp, ro, 16));
    /* a fault in the middle of a buffer: last valid byte before an unmapped page */
    two[4094] = two[4095] = 0;
    R("bad.edge.i2c_read", read(ic, two + 4094, 16));
    printf("edge.prefix=%02x%02x\n", two[4094], two[4095]);

    /* valid calls still work, including large transfers */
    v = 77; R("ok.wd_settimeout", ioctl(wd, WDIOC_SETTIMEOUT, &v));
    printf("ok.wd_settimeout.v=%d\n", v);
    memset(buf, 0, sizeof(buf));
    R("ok.i2c_read", read(ic, buf, 16));
    printf("ok.i2c_read.filled=%d\n", all_eq(buf, 16, 0xff));
    big = malloc(42 * 8192 + 1);
    memset(big, 0, 42 * 8192 + 1);
    {
        static struct i2c_msg ms[42];
        for (i = 0; i < 42; i++) {
            ms[i].addr = 0x50; ms[i].flags = I2C_M_RD; ms[i].len = 8192; ms[i].buf = big + 8192 * i;
        }
        d.msgs = ms; d.nmsgs = 42;
        R("ok.i2c_rdwr_big", ioctl(ic, I2C_RDWR, &d));
        printf("ok.i2c_rdwr_big.filled=%d\n", all_eq(big, 42 * 8192, 0xff) && big[42 * 8192] == 0);
    }
    free(big);
    big = malloc((1 << 20) + 1);
    memset(big, 0, (1 << 20) + 1);
    {
        static struct spi_ioc_transfer ts[16];
        memset(ts, 0, sizeof(ts));
        for (i = 0; i < 16; i++) {
            ts[i].rx_buf = (uintptr_t)(big + 65536 * i);
            ts[i].tx_buf = (uintptr_t)(big + 65536 * i);
            ts[i].len = 65536;
        }
        R("ok.spi_msg_big", ioctl(sp, SPI_IOC_MESSAGE(16), ts));
        printf("ok.spi_msg_big.filled=%d\n", all_eq(big, 1 << 20, 0xff) && big[1 << 20] == 0);
    }
    free(big);

    close(wd); close(gp); close(ic); close(sp);
    after = count_fds();
    printf("fds_before=%d\nfds_after=%d\n", before, after);
}

/* pipe creation fails (RLIMIT_NOFILE): the errno is passed on, memory not touched */
static void s_nofd(const char *p)
{
    struct rlimit rl;
    int fd, v = 0x5a5a5a5a, fds[64], n = 0;
    fd = open(p, O_RDWR);
    res("open", fd);
    getrlimit(RLIMIT_NOFILE, &rl);
    rl.rlim_cur = 64;
    setrlimit(RLIMIT_NOFILE, &rl);
    while (n < 64 && (fds[n] = open("/dev/null", O_RDONLY)) >= 0)
        n++;
    R("getstatus", ioctl(fd, WDIOC_GETSTATUS, &v));
    printf("getstatus.v=0x%x\n", v);
    while (n > 0)
        close(fds[--n]);
    R("getstatus2", ioctl(fd, WDIOC_GETSTATUS, &v));
    printf("getstatus2.v=0x%x\n", v);
    close(fd);
}

static void s_spam(const char *p, int n, int distinct)
{
    char path[512];
    int i, fd, opened = 0;
    uint8_t b[4];
    for (i = 0; i < n; i++) {
        if (distinct)
            snprintf(path, sizeof(path), "%s%d", p, i);
        else
            snprintf(path, sizeof(path), "%s", p);
        fd = open(path, O_RDWR);
        if (fd < 0)
            continue;
        opened++;
        ioctl(fd, WDIOC_KEEPALIVE, 0);
        read(fd, b, 4);
        close(fd);
    }
    printf("opened=%d\n", opened);
}

/* ---------------------------------------------------------------- exec */

extern char **environ;

/* run after exec: is libhwmock loaded, what LD_PRELOAD came through, does a rule fire? */
static void s_child(const char *p)
{
    char line[1024];
    FILE *f = fopen("/proc/self/maps", "r");
    int mapped = 0, npre = 0, fd;
    char **e;
    const char *v = getenv("LD_PRELOAD");
    while (f && fgets(line, sizeof(line), f))
        if (strstr(line, "libhwmock"))
            mapped = 1;
    if (f)
        fclose(f);
    for (e = environ; *e; e++)
        if (!strncmp(*e, "LD_PRELOAD=", 11))
            npre++;
    printf("child.mapped=%d\nchild.preload=%s\nchild.npreload=%d\n", mapped, v ? v : "(unset)", npre);
    errno = 0;
    fd = open(p, O_RDWR);
    res("child.open", fd);
    if (fd >= 0)
        R("child.ioctl", ioctl(fd, WDIOC_KEEPALIVE, 0));
}

static char *child_argv(const char *p, char **argv)
{
    argv[0] = "hwmock_driver";
    argv[1] = "child";
    argv[2] = (char *)p;
    argv[3] = NULL;
    return argv[0];
}

/* servd-like: fixed environment without LD_PRELOAD */
static void s_execle_clean(const char *p)
{
    char *env[] = { "PATH=/bin:/usr/bin:/sbin:/usr/sbin", "HOME=/", NULL };
    errno = 0;
    R("execle", execle("/proc/self/exe", "hwmock_driver", "child", p, (char *)NULL, env));
}

static void s_execve_env(const char *p, const char *preload)
{
    char pre[4096], *argv[4];
    char *env[] = { "PATH=/bin", pre, NULL };
    snprintf(pre, sizeof(pre), "LD_PRELOAD=%s", preload ? preload : "");
    if (!preload || !strcmp(preload, "-"))
        env[1] = NULL;
    child_argv(p, argv);
    R("execve", execve("/proc/self/exe", argv, env));
}

/* more than 1024 environment entries: passed through unchanged */
static void s_execve_bigenv(const char *p, int n)
{
    static char *env[2000];
    static char vals[2000][16];
    char *argv[4];
    int i;
    for (i = 0; i < n && i < 1999; i++) {
        snprintf(vals[i], sizeof(vals[i]), "X%d=1", i);
        env[i] = vals[i];
    }
    env[i] = NULL;
    child_argv(p, argv);
    R("execve", execve("/proc/self/exe", argv, env));
}

/* failing execve: -1/ENOENT, the caller continues, its envp is untouched */
static void s_execve_fail(const char *p)
{
    char s0[] = "PATH=/bin", s1[] = "LD_PRELOAD=/nonexistent/x.so";
    char *env[] = { s0, s1, NULL }, *argv[4];
    child_argv(p, argv);
    R("execve", execve("/nonexistent/prog", argv, env));
    R("execle", execle("/nonexistent/prog", "x", (char *)NULL, env));
    printf("env_unchanged=%d\n", env[0] == s0 && env[1] == s1 && env[2] == NULL &&
           !strcmp(s0, "PATH=/bin") && !strcmp(s1, "LD_PRELOAD=/nonexistent/x.so"));
    printf("continued=1\n");
}

#define A10 "a", "a", "a", "a", "a", "a", "a", "a", "a", "a"
#define A100 A10, A10, A10, A10, A10, A10, A10, A10, A10, A10
static void s_execle_manyargs(const char *p)
{
    char *env[] = { "PATH=/bin", NULL };
    (void)p;
    R("execle_1101", execle("/proc/self/exe", "a", A100, A100, A100, A100, A100, A100, A100, A100,
                            A100, A100, A100, (char *)NULL, env));
    printf("continued=1\n");
}

/* a mocked number replaced behind libhwmock's back must pass through to the real file */
static void s_stale(const char *p)
{
    int fd, pp[2], v;
    char buf[16];
    FILE *f;

    /* dup2(pipe, mocked fd) */
    errno = 0;
    fd = open(p, O_RDWR);
    res("open", fd);
    pipe(pp);
    write(pp[1], "hello", 5);
    R("dup2", dup2(pp[0], fd));
    memset(buf, 0, sizeof(buf));
    R("dup2.read", read(fd, buf, sizeof(buf)));
    printf("dup2.data=%s\n", buf);
    v = 0;
    R("dup2.ioctl", ioctl(fd, _IOR('G', 1, int), &v));
    close(fd); close(pp[0]); close(pp[1]);

    /* fclose(fdopen(mocked fd)) then pipe() reuses the number */
    fd = open(p, O_RDWR);
    res("open2", fd);
    f = fdopen(fd, "r+");
    fclose(f);                      /* libc-internal close, not seen by libhwmock */
    pipe(pp);
    printf("reused=%d\n", pp[0] == fd);
    write(pp[1], "world", 5);
    memset(buf, 0, sizeof(buf));
    R("fdopen.read", read(pp[0], buf, sizeof(buf)));
    printf("fdopen.data=%s\n", buf);
    close(pp[0]); close(pp[1]);

    /* a live mocked fd still works after the checks */
    fd = open(p, O_RDWR);
    v = 0;
    R("live.ioctl", ioctl(fd, _IOR('G', 1, int), &v));
    printf("live.v=0x%x\n", v);
    close(fd);
}

int main(int argc, char **argv)
{
    const char *sc, *p;
    int n;
    if (argc < 3) {
        fprintf(stderr, "usage: %s <scenario> <path> [n]\n", argv[0]);
        return 2;
    }
    sc = argv[1];
    p = argv[2];
    n = argc > 3 ? atoi(argv[3]) : 10;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(sc, "open")) s_open(p, 0);
    else if (!strcmp(sc, "open64")) s_open(p, 1);
    else if (!strcmp(sc, "creat")) s_creat(p);
    else if (!strcmp(sc, "watchdog")) s_watchdog(p);
    else if (!strcmp(sc, "gpio")) s_gpio(p);
    else if (!strcmp(sc, "i2c")) s_i2c(p);
    else if (!strcmp(sc, "spi")) s_spi(p);
    else if (!strcmp(sc, "null")) s_null(p);
    else if (!strcmp(sc, "reuse")) s_reuse(p);
    else if (!strcmp(sc, "badptr")) s_badptr(p);
    else if (!strcmp(sc, "nofd")) s_nofd(p);
    else if (!strcmp(sc, "child")) s_child(p);
    else if (!strcmp(sc, "stale")) s_stale(p);
    else if (!strcmp(sc, "execle_clean")) s_execle_clean(p);
    else if (!strcmp(sc, "execve_env")) s_execve_env(p, argc > 3 ? argv[3] : NULL);
    else if (!strcmp(sc, "execve_bigenv")) s_execve_bigenv(p, n);
    else if (!strcmp(sc, "execve_fail")) s_execve_fail(p);
    else if (!strcmp(sc, "execle_manyargs")) s_execle_manyargs(p);
    else if (!strcmp(sc, "spam_same")) s_spam(p, n, 0);
    else if (!strcmp(sc, "spam_many")) s_spam(p, n, 1);
    else {
        fprintf(stderr, "unknown scenario %s\n", sc);
        return 2;
    }
    return 0;
}
