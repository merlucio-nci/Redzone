__attribute__((noinline)) int null_deref(volatile int *p) {
    return *p;
}

int main(void) {
    return null_deref((volatile int *)0);
}
