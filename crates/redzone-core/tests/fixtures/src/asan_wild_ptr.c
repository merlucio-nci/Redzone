__attribute__((noinline)) int wild_ptr(volatile int *p) {
    return *p;
}

int main(void) {
    return wild_ptr((volatile int *)0xdeadbeefUL);
}
