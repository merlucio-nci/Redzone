#include <stdint.h>
#include <stdlib.h>

__attribute__((noinline)) int oob_read(const uint8_t *buf, size_t n) {
    int sum = 0;
    for (size_t i = 0; i <= n; i++) {
        sum += buf[i];
    }
    return sum;
}

int main(void) {
    uint8_t *buf = malloc(16);
    if (buf == NULL) {
        return 2;
    }
    for (size_t i = 0; i < 16; i++) {
        buf[i] = (uint8_t)i;
    }
    int sum = oob_read(buf, 16);
    free(buf);
    return sum == 0;
}
