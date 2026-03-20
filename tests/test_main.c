#include "greatest.h"
#include "parse_ports.c"
#include "parse_args.c"

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();

    RUN_SUITE(single_port_suite);
    RUN_SUITE(comma_suite);
    RUN_SUITE(range_suite);
    RUN_SUITE(edge_cases_suite);

    RUN_SUITE(parse_args_suite);

    GREATEST_MAIN_END();
}