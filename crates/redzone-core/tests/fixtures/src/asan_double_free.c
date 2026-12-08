#include <stdlib.h>

__attribute__((noinline)) void double_free_bug(void *p) {
    free(p);
    free(p);
}

int main(void) {
    void *p = malloc(32);
    if (p == NULL) {
        return 2;
    }
    double_free_bug(p);
    return 0;
}
