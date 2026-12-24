#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mntent.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/sem.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include "alias.h"
#include "nvram.h"
#include "config.h"

/* Generate variable declarations for external NVRAM data. */
#define NATIVE(a, b)
#define PATH(a)
#define FIRMAE_PATH(a)
#define FIRMAE_PATH2(a)
#define TABLE(a) \
    extern const char *a[] __attribute__((weak));

    NVRAM_DEFAULTS_PATH
#undef TABLE
#undef FIRMAE_PATH2
#undef FIRMAE_PATH
#undef PATH
#undef NATIVE

// https://lkml.org/lkml/2007/3/9/10
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]) + sizeof(typeof(int[1 - 2 * !!__builtin_types_compatible_p(typeof(arr), typeof(&arr[0]))])) * 0)

/* A key path is MOUNT_POINT plus one entry name (at most NAME_MAX bytes) and
   the terminating NUL, so it never needs a full PATH_MAX buffer on the stack. */
#define KEY_PATH_SIZE (sizeof(MOUNT_POINT) + NAME_MAX)

#define PRINT_MSG(fmt, ...) do { if (DEBUG) { fprintf(stderr, "%s: "fmt, __FUNCTION__, __VA_ARGS__); } } while (0)

/* Weak symbol definitions for library functions that may not be present */
__typeof__(ftok) __attribute__((weak)) ftok;

/* Global variables */
static int init = 0;
static char temp[BUFFER_SIZE];
static int is_load_env = 0;
static int firmae_nvram = 0;

static void firmae_load_env()
{
    char* env = getenv("FIRMAE_NVRAM");
    if (env && env[0] == 't')
        firmae_nvram = 1;
    is_load_env = 1;
}

static int sem_get(void) {
    int key, semid = 0;
    unsigned int timeout = 0;
    struct sembuf sembuf = {
        .sem_num = 0,
        .sem_op = 1,
        .sem_flg = 0,
    };

    // Generate key for semaphore based on the mount point
    if (!ftok || (key = ftok(MOUNT_POINT, IPC_KEY)) == -1) {
        PRINT_MSG("%s\n", "Unable to get semaphore key! Utilize altenative key.. by SR");
        return -1;
    }

    PRINT_MSG("Key: %x\n", key);

    // Get the semaphore using the key
    if ((semid = semget(key, 1, IPC_CREAT | IPC_EXCL | 0666)) >= 0) {
        // Unlock the semaphore and set the sem_otime field
        if (semop(semid, &sembuf, 1) == -1) {
            PRINT_MSG("%s\n", "Unable to initialize semaphore!");
            // Clean up semaphore
            semctl(semid, 0, IPC_RMID);
            semid = -1;
        }
    }
    else if (errno == EEXIST) {
        // Get the semaphore in non-exclusive mode
        if ((semid = semget(key, 1, 0)) < 0) {
            PRINT_MSG("%s\n", "Unable to get semaphore non-exclusively!");
            return semid;
        }

        // The creator's first semop sets sempid. GETPID avoids passing a
        // libc-specific semid_ds layout across the guest ABI.
        while (timeout++ < IPC_TIMEOUT) {
            int owner = semctl(semid, 0, GETPID);
            if (owner < 0) return -1;
            if (owner > 0) return semid;
        }
        if  (timeout >= IPC_TIMEOUT)
            PRINT_MSG("Waiting for semaphore timeout (Key: %x, Semaphore: %x)...\n", key, semid);
    }

    return (timeout < IPC_TIMEOUT) ? semid : -1;
}

static int sem_lock(void) {
    int semid;
    struct sembuf sembuf = {
        .sem_num = 0,
        .sem_op = -1,
        .sem_flg = SEM_UNDO,
    };
    char mount_buf[BUFFER_SIZE];
    struct mntent entry, *ent;
    FILE *mnt = NULL;

    // If not initialized, check for existing mount before triggering NVRAM init
    if (!init) {
        if ((mnt = setmntent("/proc/mounts", "r"))) {
            while ((ent = getmntent_r(mnt, &entry, mount_buf, sizeof(mount_buf)))) {
                if (strlen(ent->mnt_dir) == sizeof(MOUNT_POINT) - 2 &&
                    !strncmp(ent->mnt_dir, MOUNT_POINT, sizeof(MOUNT_POINT) - 2)) {
                    init = 1;
                    PRINT_MSG("%s\n", "Already initialized!");
                    endmntent(mnt);
                    goto cont;
                }
            }
            endmntent(mnt);
        }

        PRINT_MSG("%s\n", "Triggering NVRAM initialization!");
        nvram_init();
    }

cont:
    if ((semid = sem_get()) == -1) {
        PRINT_MSG("%s\n", "Unable to get semaphore!");
        return -1;
    }
    while (semop(semid, &sembuf, 1) == -1) {
        if (errno == EINTR) continue;
        PRINT_MSG("%s\n", "Unable to lock semaphore!");
        return -1;
    }
    return semid;
}

static void sem_unlock(int semid) {
    struct sembuf op = { .sem_num = 0, .sem_op = 1, .sem_flg = SEM_UNDO };
    if (semid >= 0) {
        while (semop(semid, &op, 1) == -1) {
            if (errno == EINTR) continue;
            PRINT_MSG("%s\n", "Unable to unlock semaphore!");
            break;
        }
    }
}

int nvram_init(void) {
    FILE *f;

    PRINT_MSG("%s\n", "Initializing NVRAM...");

    if (init) {
        PRINT_MSG("%s\n", "Early termination!");
        return E_SUCCESS;
    }
    init = 1;

    int semid = sem_lock();

    if (mount("tmpfs", MOUNT_POINT, "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV | MS_SYNCHRONOUS, "") == -1) {
        sem_unlock(semid);
        init = 0;
        PRINT_MSG("Unable to mount tmpfs on mount point %s!\n", MOUNT_POINT);
        return E_FAILURE;
    }

    // Checked by certain Ralink routers
    if ((f = fopen("/var/run/nvramd.pid", "w+")) == NULL) {
        PRINT_MSG("Unable to touch Ralink PID file: %s!\n", "/var/run/nvramd.pid");
    }
    else {
        fclose(f);
    }

    sem_unlock(semid);

    return nvram_set_default();
}

int nvram_reset(void) {
    PRINT_MSG("%s\n", "Reseting NVRAM...");

    if (nvram_clear() != E_SUCCESS) {
        PRINT_MSG("%s\n", "Unable to clear NVRAM!");
        return E_FAILURE;
    }

    return nvram_set_default();
}

/* The 32-bit guest libc may use either 32- or 64-bit ino_t for readdir().
   Linux getdents64 supplies a single record layout on all our targets. */
struct key_dir {
    int fd;
    size_t pos, used;
    _Alignas(uint64_t) char records[1024];
};

struct key_dirent64 {
    uint64_t ino;
    int64_t offset;
    unsigned short length;
    unsigned char type;
    char name[];
};

static const char *next_key(struct key_dir *dir) {
    for (;;) {
        if (dir->pos == dir->used) {
            long n;
            do {
                n = syscall(SYS_getdents64, dir->fd, dir->records, sizeof(dir->records));
            } while (n < 0 && errno == EINTR);
            if (n <= 0) {
                if (n == 0) errno = 0;
                return NULL;
            }
            dir->pos = 0;
            dir->used = (size_t)n;
        }
        const struct key_dirent64 *entry = (const void *)(dir->records + dir->pos);
        dir->pos += entry->length;
        if (strcmp(entry->name, ".") && strcmp(entry->name, "..")) return entry->name;
    }
}

static int key_path(char path[KEY_PATH_SIZE], const char *key);

int nvram_clear(void) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    const char *name;
    int ret = E_SUCCESS;

    PRINT_MSG("%s\n", "Clearing NVRAM...");

    int semid = sem_lock();

    struct key_dir dir = { .fd = open(MOUNT_POINT, O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if (dir.fd < 0) {
        sem_unlock(semid);
        PRINT_MSG("Unable to open directory %s!\n", MOUNT_POINT);
        return E_FAILURE;
    }

    while ((name = next_key(&dir))) {
        if (!key_path(path, name)) {
            PRINT_MSG("Skipping unusable entry %s!\n", name);
            ret = E_FAILURE;
            continue;
        }

        PRINT_MSG("%s\n", path);

        if (unlink(path) == -1 && errno != ENOENT) {
            PRINT_MSG("Unable to unlink %s!\n", path);
            ret = E_FAILURE;
        }
    }

    if (errno) ret = E_FAILURE;
    close(dir.fd);
    sem_unlock(semid);
    return ret;
}

int nvram_close(void) {
    PRINT_MSG("%s\n", "Closing NVRAM...");
    return E_SUCCESS;
}

/* Find a complete entry without modifying the stored list. */
static char *list_entry(char *list, const char *val) {
    size_t len = strlen(val);
    for (char *p = list; *p;) {
        char *sep = strchr(p, (unsigned char)LIST_SEP[0]);
        size_t n = sep ? (size_t)(sep - p) : strlen(p);
        if (n == len && !memcmp(p, val, n)) return p;
        if (!sep) break;
        p = sep + 1;
    }
    return NULL;
}

int nvram_list_add(const char *key, const char *val) {
    char list[BUFFER_SIZE];
    if (!key || !val || strchr(val, (unsigned char)LIST_SEP[0])) return E_FAILURE;
    if (nvram_get_buf(key, list, sizeof(list)) != E_SUCCESS) list[0] = '\0';
    if (list_entry(list, val)) return E_SUCCESS;
    size_t used = strlen(list);
    size_t prefix = used + (used != 0);
    if (strlen(val) >= sizeof(list) - prefix) return E_FAILURE;
    if (used) list[used] = LIST_SEP[0];
    strcpy(list + prefix, val);
    return nvram_set(key, list);
}

char *nvram_list_exist(const char *key, const char *val, int magic) {
    if (!val || nvram_get_buf(key, temp, sizeof(temp)) != E_SUCCESS) return NULL;
    char *entry = list_entry(temp, val);
    if (entry && (unsigned)magic == LIST_MAGIC) {
        entry[strlen(val)] = '\0';
        return entry;
    }
    return entry ? (char *)E_SUCCESS : NULL;
}

int nvram_list_del(const char *key, const char *val) {
    char list[BUFFER_SIZE];
    if (!key || !val) return E_FAILURE;
    if (nvram_get_buf(key, list, sizeof(list)) != E_SUCCESS) return E_SUCCESS;
    char *entry = list_entry(list, val);
    if (!entry) return E_SUCCESS;
    char *end = entry + strlen(val);
    if (*end) memmove(entry, end + 1, strlen(end + 1) + 1);
    else if (entry == list) *entry = '\0';
    else entry[-1] = '\0';
    return nvram_set(key, list);
}

char *nvram_get(const char *key) {
// Some routers pass the key as the second argument, instead of the first.
// We attempt to fix this directly in assembly for MIPS if the key is NULL.
#if defined(mips)
    if (!key) {
        asm ("move %0, $a1" :"=r"(key));
    }
#endif

    return (nvram_get_buf(key, temp, BUFFER_SIZE) == E_SUCCESS) ? strndup(temp, BUFFER_SIZE) : NULL;
}

char *nvram_safe_get(const char *key) {
    char* ret = nvram_get(key);
    return ret ? ret : strdup("");
}

char *nvram_default_get(const char *key, const char *val) {
    char *ret = nvram_get(key);

    PRINT_MSG("%s = %s || %s\n", key, ret, val);

    if (ret) {
        return ret;
    }

    if (val && nvram_set(key, val)) {
        return nvram_get(key);
    }

    return NULL;
}

/* Each key names one entry immediately underneath MOUNT_POINT. */
static int key_path(char path[KEY_PATH_SIZE], const char *key) {
    if (!key || !*key || strchr(key, '/') || !strcmp(key, ".") || !strcmp(key, ".."))
        return 0;
    size_t n = strlen(key);
    if (n > NAME_MAX) return 0;
    memcpy(path, MOUNT_POINT, sizeof(MOUNT_POINT) - 1);
    memcpy(path + sizeof(MOUNT_POINT) - 1, key, n + 1);
    return 1;
}

static FILE *open_key(const char *path, int writing) {
    int flags = writing ? O_WRONLY | O_CREAT : O_RDONLY;
    int fd = open(path, flags | O_NOFOLLOW | O_NONBLOCK, 0666);
    if (fd < 0) return NULL;
    /* The store is a nodev tmpfs. O_NOFOLLOW rejects links; a pipe cannot
       seek. Avoid struct stat here: its layout varies between guest libcs. */
    FILE *f = NULL;
    /* Guest libcs use different widths for off_t under the same symbol
       names. The Linux calls below only take a zero native-word offset. */
    if (syscall(SYS_lseek, fd, 0L, SEEK_CUR) >= 0 &&
        (!writing || syscall(SYS_ftruncate, fd, 0L) == 0))
        f = fdopen(fd, writing ? "wb" : "rb");
    if (!f) close(fd);
    return f;
}

int nvram_get_buf(const char *key, char *buf, size_t sz) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    FILE *f;
    if (!is_load_env) firmae_load_env();

    if (!buf || !sz) {
        PRINT_MSG("NULL output buffer, key: %s!\n", key);
        return E_FAILURE;
    }

    if (!key) {
        if (firmae_nvram) buf[0] = '\0';
        return firmae_nvram ? E_SUCCESS : E_FAILURE;
    }

    PRINT_MSG("%s\n", key);

    if (!key_path(path, key)) return E_FAILURE;

    int semid = sem_lock();

    if ((f = open_key(path, 0)) == NULL) {
        sem_unlock(semid);
        PRINT_MSG("Unable to open key: %s! Set default value to \"\"\n", path);
        if (firmae_nvram)
        {
            //If key value is not found, make the default value to ""
            if (!strcmp(key, "noinitrc"))
                return E_FAILURE;
            strcpy(buf,"");
            return E_SUCCESS;
        }
        else
            return E_FAILURE;
    }
    else
    {
        PRINT_MSG("\n\n[NVRAM] %zu %s\n\n", strlen(key), key);
    }

    int result = E_SUCCESS;
    if (fgets(buf, sz > INT_MAX ? INT_MAX : (int)sz, f) != buf) {
        if (ferror(f)) result = E_FAILURE;
        buf[0] = '\0';
    }

    fclose(f);
    sem_unlock(semid);

    PRINT_MSG("= \"%s\"\n", buf);
    return result;
}

int nvram_get_int(const char *key) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    FILE *f;
    int ret;

    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s\n", key);

    if (!key_path(path, key)) return E_FAILURE;

    int semid = sem_lock();

    if ((f = open_key(path, 0)) == NULL) {
        sem_unlock(semid);
        PRINT_MSG("Unable to open key: %s!\n", path);
        return E_FAILURE;
    }

    if (fread(&ret, sizeof(ret), 1, f) != 1) {
        fclose(f);
        sem_unlock(semid);
        PRINT_MSG("Unable to read key: %s!\n", path);
        return E_FAILURE;
    }
    fclose(f);
    sem_unlock(semid);

    PRINT_MSG("= %d\n", ret);

    return ret;
}

int nvram_getall(char *buf, size_t len) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    const char *name;
    size_t pos = 0, ret;
    FILE *f;

    if (!buf || !len) {
        PRINT_MSG("%s\n", "NULL buffer or zero length!");
        return E_FAILURE;
    }

    int semid = sem_lock();

    struct key_dir dir = { .fd = open(MOUNT_POINT, O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if (dir.fd < 0) {
        sem_unlock(semid);
        PRINT_MSG("Unable to open directory %s!\n", MOUNT_POINT);
        return E_FAILURE;
    }

    buf[0] = '\0';
    int result = E_SUCCESS;
    for (;;) {
        name = next_key(&dir);
        if (!name) {
            if (errno) result = E_FAILURE;
            break;
        }
        size_t key_len = strlen(name);
        if (len - pos < key_len + 2 || !key_path(path, name) ||
            !(f = open_key(path, 0))) {
            result = E_FAILURE;
            break;
        }
        memcpy(buf + pos, name, key_len);
        pos += key_len;
        buf[pos++] = '=';
        ret = fread(buf + pos, 1, len - pos - 1, f);
        if (fgetc(f) != EOF || ferror(f)) result = E_FAILURE;
        fclose(f);
        pos += ret;
        buf[pos++] = '\0';
        if (result == E_FAILURE) break;
    }
    if (pos < len) buf[pos] = '\0';
    close(dir.fd);
    sem_unlock(semid);
    return result;
}

int nvram_set(const char *key, const char *val) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    FILE *f;

    if (!key || !val) {
        PRINT_MSG("%s\n", "NULL key or value!");
        return E_FAILURE;
    }

    PRINT_MSG("%s = \"%s\"\n", key, val);

    if (!key_path(path, key)) return E_FAILURE;

    int semid = sem_lock();

    if ((f = open_key(path, 1)) == NULL) {
        sem_unlock(semid);
        PRINT_MSG("Unable to open key: %s!\n", path);
        return E_FAILURE;
    }

    if (fwrite(val, sizeof(*val), strlen(val), f) != strlen(val)) {
        fclose(f);
        sem_unlock(semid);
        PRINT_MSG("Unable to write value: %s to key: %s!\n", val, path);
        return E_FAILURE;
    }

    int closed = fclose(f);
    sem_unlock(semid);
    return closed == 0 ? E_SUCCESS : E_FAILURE;
}

int nvram_set_int(const char *key, const int val) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    FILE *f;

    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s = %d\n", key, val);

    if (!key_path(path, key)) return E_FAILURE;

    int semid = sem_lock();

    if ((f = open_key(path, 1)) == NULL) {
        sem_unlock(semid);
        PRINT_MSG("Unable to open key: %s!\n", path);
        return E_FAILURE;
    }

    if (fwrite(&val, sizeof(val), 1, f) != 1) {
        fclose(f);
        sem_unlock(semid);
        PRINT_MSG("Unable to write value: %d to key: %s!\n", val, path);
        return E_FAILURE;
    }

    int closed = fclose(f);
    sem_unlock(semid);
    return closed == 0 ? E_SUCCESS : E_FAILURE;
}

int nvram_set_default(void) {
    int ret = nvram_set_default_builtin();
    PRINT_MSG("Loading built-in default values = %d!\n", ret);
    if (!is_load_env) firmae_load_env();

#define NATIVE(a, b) \
    if (!system(a)) { \
        PRINT_MSG("Executing native call to built-in function: %s (%p) = %d!\n", #b, b, b); \
    }

#define TABLE(a) \
    PRINT_MSG("Checking for symbol \"%s\"...\n", #a); \
    if (a) { \
        PRINT_MSG("Loading from native built-in table: %s (%p) = %d!\n", #a, a, nvram_set_default_table(a)); \
    }

#define PATH(a) \
    if (!access(a, R_OK)) { \
        PRINT_MSG("Loading from default configuration file: %s = %d!\n", a, foreach_nvram_from(a, (void (*)(const char *, const char *, void *)) nvram_set, NULL)); \
    }
#define FIRMAE_PATH(a) \
    if (firmae_nvram && !access(a, R_OK)) { \
        PRINT_MSG("Loading from default configuration file: %s = %d!\n", a, foreach_nvram_from(a, (void (*)(const char *, const char *, void *)) nvram_set, NULL)); \
    }
#define FIRMAE_PATH2(a) \
    if (firmae_nvram && !access(a, R_OK)) { \
        PRINT_MSG("Loading from default configuration file: %s = %d!\n", a, parse_nvram_from_file(a)); \
    }

    NVRAM_DEFAULTS_PATH
#undef FIRMAE_PATH2
#undef FIRMAE_PATH
#undef PATH
#undef NATIVE
#undef TABLE

    // /usr/etc/default in DGN3500-V1.1.00.30_NA.zip
    FILE *file;
    if (firmae_nvram &&
        !access("/firmadyne/nvram_files", R_OK) &&
        (file = fopen("/firmadyne/nvram_files", "r")))
    {
        char line[256];
        char *nvram_file;
        char *file_type;
        while (fgets(line, sizeof line, file) != NULL)
        {
            line[strcspn(line, "\r\n")] = '\0';
            nvram_file = strtok(line, " ");
            file_type = strtok(NULL, " ");
            file_type = strtok(NULL, " ");

            if (!nvram_file || !file_type || access(nvram_file, R_OK) == -1)
                continue;

            if (strstr(file_type, "ELF") == NULL)
                PRINT_MSG("Loading from default configuration file: %s = %d!\n", nvram_file, parse_nvram_from_file(nvram_file));
        }
        fclose(file);
    }

    return nvram_set_default_image();
}

static int nvram_set_default_builtin(void) {
    int ret = E_SUCCESS;
    char nvramKeyBuffer[100]="";
    int index=0;
    if (!is_load_env) firmae_load_env();

    PRINT_MSG("%s\n", "Setting built-in default values!");

#define ENTRY(a, b, c) \
    if (b(a, c) != E_SUCCESS) { \
        PRINT_MSG("Unable to initialize built-in NVRAM value %s!\n", a); \
        ret = E_FAILURE; \
    }

#define FIRMAE_ENTRY(a, b, c) \
    if (firmae_nvram && b(a, c) != E_SUCCESS) { \
        PRINT_MSG("Unable to initialize built-in NVRAM value %s!\n", a); \
        ret = E_FAILURE; \
    }

#define FIRMAE_FOR_ENTRY(a, b, c, d, e) \
    index = d; \
    if (firmae_nvram) { \
        while (index != e) { \
            snprintf(nvramKeyBuffer, 0x1E, a, index++); \
            ENTRY(nvramKeyBuffer, b, c) \
        } \
    }

    NVRAM_DEFAULTS
#undef FIRMAE_FOR_ENTRY
#undef FIRMAE_ENTRY
#undef ENTRY

    return ret;
}

/* Copy one override without a shell or wildcard expansion. Do not follow
   links, truncate before the first read, or hide delayed write errors. */
static int copy_override(int dirfd, const char *name) {
    char path[KEY_PATH_SIZE], buf[1024];
    if (!key_path(path, name)) return E_FAILURE;
    /* Older guest libcs may not export openat. Use the same Linux syscall
       interface as the directory iterator above. */
    int src = syscall(SYS_openat, dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
    if (src < 0) return E_FAILURE;
    int ret = E_FAILURE;
    FILE *dest = NULL;
    if (syscall(SYS_lseek, src, 0L, SEEK_CUR) < 0) goto done;
    for (;;) {
        ssize_t n = read(src, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (!dest && !(dest = open_key(path, 1))) break;
        if (!n) {
            ret = E_SUCCESS;
            break;
        }
        if (fwrite(buf, 1, (size_t)n, dest) != (size_t)n) break;
    }
done:
    if (close(src) != 0) ret = E_FAILURE;
    if (dest && fclose(dest) != 0) ret = E_FAILURE;
    return ret;
}

static int nvram_set_default_image(void) {
    /* Without a semaphore (-1, e.g. a guest libc that has no ftok) copy
       unlocked, as every other function here does. */
    int semid = sem_lock();
    int ret = E_SUCCESS;
    struct key_dir dir = { .fd = open(OVERRIDE_POINT, O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if (dir.fd < 0) {
        /* Firmware images need not provide an override directory. */
        if (errno != ENOENT) ret = E_FAILURE;
    } else {
        const char *name;
        while ((name = next_key(&dir))) {
            if (*name == '.') continue;  /* skip hidden files as before */
            if (!copy_override(dir.fd, name)) ret = E_FAILURE;
        }
        if (errno) ret = E_FAILURE;
        if (close(dir.fd) != 0) ret = E_FAILURE;
    }
    sem_unlock(semid);
    return ret;
}

static int nvram_set_default_table(const char *tbl[]) {
    size_t i = 0;

    while (tbl[i]) {
        nvram_set(tbl[i], tbl[i + 1]);
        i += (tbl[i + 2] != 0 && tbl[i + 2] != (char *) 1) ? 2 : 3;
    }

    return E_SUCCESS;
}

int nvram_unset(const char *key) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;

    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s\n", key);

    if (!key_path(path, key)) return E_FAILURE;

    int semid = sem_lock();
    if (unlink(path) == -1 && errno != ENOENT) {
        sem_unlock(semid);
        PRINT_MSG("Unable to unlink %s!\n", path);
        return E_FAILURE;
    }
    sem_unlock(semid);
    return E_SUCCESS;
}

int nvram_match(const char *key, const char *val) {
    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    if (nvram_get_buf(key, temp, BUFFER_SIZE) != E_SUCCESS) {
        return !val ? E_SUCCESS : E_FAILURE;
    }

    PRINT_MSG("%s (%s) ?= \"%s\"\n", key, temp, val);

    if (!val || strncmp(temp, val, BUFFER_SIZE)) {
        PRINT_MSG("%s\n", "false");
        return E_FAILURE;
    }

    PRINT_MSG("%s\n", "true");
    return E_SUCCESS;
}

int nvram_invmatch(const char *key, const char *val) {
    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s ~?= \"%s\"\n", key, val);
    return !nvram_match(key, val);
}

int nvram_commit(void) {
    int semid = sem_lock();
    sync();
    sem_unlock(semid);

    return E_SUCCESS;
}

int parse_nvram_from_file(const char *file)
{
    FILE *f = fopen(file, "rb");
    if (!f) return E_FAILURE;

    /* NUL-delimited key=value records. Skip oversized or incomplete records
       as a unit so a suffix can never become a different setting. */
    char record[2048];
    size_t used = 0;
    int ch, result = E_SUCCESS;
    while ((ch = fgetc(f)) != EOF) {
        if (ch != 0) {
            if (used < sizeof(record)) record[used++] = (char)ch;
            continue;
        }
        if (used && used < sizeof(record)) {
            record[used] = '\0';
            char *value = strchr(record, '=');
            if (value && value != record) {
                *value++ = '\0';
                if (nvram_set(record, value) != E_SUCCESS) result = E_FAILURE;
            }
        }
        used = 0;
    }
    if (ferror(f)) result = E_FAILURE;
    fclose(f);
    return result;
}

#ifdef FIRMAE_KERNEL
//DIR-615I2, DIR-615I3, DIR-825C1 patch
int VCTGetPortAutoNegSetting(char *a1, int a2){
    PRINT_MSG("%s\n", "Dealing wth ioctl ...");
    return 0;
}

// netgear 'Rxxxx' series patch to prevent infinite loop in httpd
int agApi_fwGetFirstTriggerConf(char *a1)
{
    PRINT_MSG("%s\n", "agApi_fwGetFirstTriggerConf called!");
    return 1;
}

// netgear 'Rxxxx' series patch to prevent infinite loop in httpd
int agApi_fwGetNextTriggerConf(char *a1)
{
    PRINT_MSG("%s\n", "agApi_fwGetNextTriggerConf called!");
    return 1;
}
#endif

// Hack to use static variables in shared library
#include "alias.c"
