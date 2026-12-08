#include <stdio.h>

static int helper(int value) {
    return value + 1;
}

int main(void) {
    return helper(0) == 1 ? 0 : 1;
}
