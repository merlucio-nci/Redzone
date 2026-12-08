__attribute__((noinline)) void lib_crash(void) {
    volatile int *p = (volatile int *)0x5678;
    *p = 1;
}
