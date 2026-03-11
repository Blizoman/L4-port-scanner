#define _DEFAULT_SOURCE
#include <stdio.h>

#include "parser.h"


int main(int argc, char* argv[]) {
    struct Config cfg = {0};
    cfg.timeout_ms = 1000;

    int res = parse_args(argc, argv, &cfg);

    if (res != 0) { return (res <0) ? 1 : 0;}
    return 0;
}