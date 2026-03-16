#include <stdio.h>

#include "parser.h"
#include "scanner.h"



int main(int argc, char* argv[]) {
    struct Config cfg = {0};
    cfg.timeout_ms = 1000;

    int return_code = parse_args(argc, argv, &cfg);
    if(return_code != 0){ return return_code; }

    return_code = run_scanner(&cfg);
    if(return_code != 0){ return return_code; }
    
    return EX_OK;
}