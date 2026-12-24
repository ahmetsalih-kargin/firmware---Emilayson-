/* Exercise the guest API on ordinary files without mounting a tmpfs. */
#include <assert.h>
#include <time.h>
#define MOUNT_POINT "nvram/"
#define OVERRIDE_POINT "overrides/"
#ifdef NO_FTOK
/* a guest libc without ftok: the weak symbol of nvram.c stays undefined */
#define ftok ftok_missing_in_libc
#endif
#include "../../sources/libnvram/nvram.c"

int main(int argc, char **argv) {
    char buf[600];
    char value[301];
    init = 1;
    assert(mkdir(MOUNT_POINT, 0700) == 0);
    assert(nvram_set_default_image() == E_SUCCESS); /* optional directory */
    assert(mkdir(OVERRIDE_POINT, 0700) == 0);
    assert(nvram_set_default_image() == E_SUCCESS);
    FILE *override = fopen(OVERRIDE_POINT "key", "wb");
    assert(override && fputs("value", override) >= 0 && fclose(override) == 0);
    assert(mkdir(MOUNT_POINT "key", 0700) == 0);
    assert(nvram_set_default_image() == E_FAILURE);
    assert(rmdir(MOUNT_POINT "key") == 0);
    assert(nvram_set_default_image() == E_SUCCESS && nvram_match("key", "value"));
    assert(symlink("key", OVERRIDE_POINT "alias") == 0);
    assert(nvram_set_default_image() == E_FAILURE);
    assert(access(MOUNT_POINT "alias", F_OK) != 0);
    assert(unlink(OVERRIDE_POINT "alias") == 0);
    assert(unlink(MOUNT_POINT "key") == 0);
    assert(symlink("../overrides/key", MOUNT_POINT "key") == 0);
    assert(nvram_set_default_image() == E_FAILURE);
    assert(unlink(MOUNT_POINT "key") == 0);
    assert(nvram_set_default_image() == E_SUCCESS && nvram_match("key", "value"));
    assert(nvram_set("key", "") == E_SUCCESS);
    assert(nvram_getall(buf, 5) == E_SUCCESS && !memcmp(buf, "key=\0", 5));
    memset(value, 'x', sizeof(value) - 1);
    value[sizeof(value) - 1] = 0;
    assert(nvram_set("key", value) == E_SUCCESS);
    memset(buf, '!', sizeof(buf));
    assert(nvram_getall(buf, 4) == E_FAILURE && buf[4] == '!');
    assert(nvram_getall(buf, 304) == E_FAILURE && buf[304] == '!');
    assert(nvram_getall(buf, 305) == E_SUCCESS && !strcmp(buf + 4, value));
    assert(nvram_get_buf("key", buf, 0) == E_FAILURE);
    assert(nvram_match("key", NULL) == E_FAILURE);
    assert(nvram_unset("key") == E_SUCCESS);

    assert(nvram_list_add("list", "first") && nvram_list_add("list", "middle"));
    assert(nvram_list_add("list", "last") && nvram_list_add("list", "middle"));
    assert(!strcmp(nvram_list_exist("list", "middle", LIST_MAGIC), "middle"));
    assert(nvram_list_del("list", "middle"));
    assert(nvram_get_buf("list", buf, sizeof(buf)) && !strcmp(buf, "first\xff" "last"));
    assert(nvram_list_del("list", "last") && nvram_list_del("list", "first"));
    assert(nvram_get_buf("list", buf, sizeof(buf)) && !*buf);

    FILE *defaults = fopen("defaults", "wb");
    const char records[] = "abc=part=two\0plain=123\0unfinished=skip";
    assert(defaults && fwrite(records, 1, sizeof(records)-1, defaults) == sizeof(records)-1);
    assert(fclose(defaults) == 0);
    for (int i = 0; i < 32; i++) assert(parse_nvram_from_file("defaults"));
    assert(nvram_match("abc", "part=two") && nvram_match("plain", "123"));
    if (argc == 2) {
        char *end = NULL;
        long seconds = strtol(argv[1], &end, 10);
        assert(*argv[1] && !*end && seconds > 0 && seconds <= 7 * 86400);
        struct timespec start, now;
        unsigned long cycles = 0;
        assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
        do {
            assert(parse_nvram_from_file("defaults"));
            assert(nvram_match("plain", "123") && nvram_getall(buf, sizeof(buf)));
            cycles++;
            usleep(10000);
            assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
        } while (now.tv_sec - start.tv_sec < seconds ||
                 (now.tv_sec - start.tv_sec == seconds && now.tv_nsec < start.tv_nsec));
        printf("%lu NVRAM cycles\n", cycles);
    }
    int parsed = 0;
    assert(envram_getf("plain", "%d", &parsed) == 0 && parsed == 123);
    assert(envram_getf("abc", "%d", &parsed) != 0);
    assert(envram_unset_func("plain") == 0);
    assert(envram_getf("plain", "%d", &parsed) != 0);
    assert(!nvram_get_buf("unfinished", buf, sizeof(buf)));
    assert(!nvram_set("group/key", value));
    assert(nvram_clear());
    /* Span multiple getdents64 batches and check every returned key once. */
    char keys[4096];
    unsigned char seen[256] = {0};
    for (int i = 0; i < 256; i++) {
        char key[16];
        snprintf(key, sizeof(key), "entry%03d", i);
        assert(nvram_set(key, "x") == E_SUCCESS);
    }
    assert(nvram_getall(keys, sizeof(keys)) == E_SUCCESS);
    int count = 0;
    for (char *p = keys; *p; p += strlen(p) + 1) {
        int i;
        assert(strlen(p) == 10 && !strcmp(p + 8, "=x"));
        assert(sscanf(p, "entry%3d", &i) == 1 && i >= 0 && i < 256 && !seen[i]++);
        count++;
    }
    assert(count == 256 && nvram_clear() == E_SUCCESS);
    assert(nvram_getall(keys, sizeof(keys)) == E_SUCCESS && !keys[0]);
    /* The longest key name still fits the bounded path buffer; one more does not. */
    char longkey[NAME_MAX + 2];
    memset(longkey, 'k', NAME_MAX + 1);
    longkey[NAME_MAX + 1] = 0;
    assert(!nvram_set(longkey, "v"));
    longkey[NAME_MAX] = 0;
    assert(nvram_set(longkey, "v") == E_SUCCESS);
    assert(nvram_getall(keys, sizeof(keys)) == E_SUCCESS && strlen(keys) == NAME_MAX + 2);
    assert(nvram_clear() == E_SUCCESS);
    assert(nvram_getall(keys, sizeof(keys)) == E_SUCCESS && !keys[0]);
    int id = sem_get();
#ifdef NO_FTOK
    assert(!ftok && id == -1);
#else
    assert(id >= 0 && semctl(id, 0, IPC_RMID) == 0);
#endif
    return 0;
}
