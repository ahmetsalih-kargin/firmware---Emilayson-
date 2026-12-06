/* Exercise the guest API on ordinary files without mounting a tmpfs. */
#include <assert.h>
#define MOUNT_POINT "nvram/"
#include "../../sources/libnvram/nvram.c"

int main(void) {
    char buf[600];
    char value[301];
    init = 1;
    assert(mkdir(MOUNT_POINT, 0700) == 0);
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
    int parsed = 0;
    assert(envram_getf("plain", "%d", &parsed) == 0 && parsed == 123);
    assert(envram_getf("abc", "%d", &parsed) != 0);
    assert(envram_unset_func("plain") == 0);
    assert(envram_getf("plain", "%d", &parsed) != 0);
    assert(!nvram_get_buf("unfinished", buf, sizeof(buf)));
    assert(!nvram_set("group/key", value));
    assert(nvram_clear());
    int id = sem_get();
    assert(id >= 0 && semctl(id, 0, IPC_RMID) == 0);
    return 0;
}
