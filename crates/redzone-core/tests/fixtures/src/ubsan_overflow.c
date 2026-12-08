#include <limits.h>

__attribute__((noinline)) int ubsan_overflow(int x) {
    return x + 1;
}

int main(void) {
    volatile int x = INT_MAX;
    return ubsan_overflow(x);
}
