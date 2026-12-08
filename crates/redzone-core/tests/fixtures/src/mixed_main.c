void lib_crash(void);

__attribute__((noinline)) void driver(void) {
    lib_crash();
}

int main(void) {
    driver();
    return 0;
}
