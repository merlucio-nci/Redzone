#include <stdint.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) void oob_write(uint8_t *buf, size_t n) {
    for (size_t i = 0; i <= n; i++) {
        buf[i] = (uint8_t)i;
    }
}

int main(void) {
    uint8_t *buf = malloc(16);
    if (buf == NULL) {
        return 2;
    }
    memset(buf, 0, 16);
    oob_write(buf, 16);
    free(buf);
    return 0;
}
