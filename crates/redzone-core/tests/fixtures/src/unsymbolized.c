#include <stdlib.h>

__attribute__((noinline)) void unsymbolized_crash(void) {
    volatile int *p = (volatile int *)0x1234;
    *p = 1;
}

int main(void) {
    unsymbolized_crash();
    return 0;
}
