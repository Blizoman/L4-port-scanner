#include <stdio.h>

#include "parser.h"
#include "scanner.h"



int main(int argc, char* argv[]) {
    struct Config cfg = {0};
    cfg.timeout_ms = 1000;

    if(parse_args(argc, argv, &cfg) != 0){ return 1;}

    if(run_scanner(&cfg) != 0){ return 1;}
    
    return 0;
}