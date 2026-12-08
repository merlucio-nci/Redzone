#include <stdlib.h>

__attribute__((noinline)) int uaf_read(int *p) {
    return *p;
}

int main(void) {
    int *p = malloc(sizeof(int));
    if (p == NULL) {
        return 2;
    }
    *p = 42;
    free(p);
    return uaf_read(p);
}
