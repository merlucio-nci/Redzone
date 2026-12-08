#include <stdio.h>

int __magma_flag = 1;

void magma_log(const char *message) {
    (void)message;
}

int main(void) {
    magma_log("seed");
    return 0;
}
