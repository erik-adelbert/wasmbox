/* An exit status that doesn't fit in 8 bits must not wrap to 0 (success). */
#include <stdlib.h>

int main(void) { exit(256); }
