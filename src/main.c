/**
 * @file        main.c
 * @brief       IPK-project-1 - L4 Scanner
 * @author      Andrej Bližnák (xblizna00)
 * @date        20.3.2026
 * @details     Manage the program flow by initializing the configuration,
 * parsing command-line arguments, and executing the network scanning engine.
 */

#include "common.h"
#include "parser.h"
#include "scanner.h"

int main(int argc, char *argv[])
{
    // Initialization of "Config" structure
    struct Config cfg = {0};
    cfg.timeout_ms = DEFAULT_TIMEOUT;

    // First part: Command line arguments parsing
    int return_code = parse_args(argc, argv, &cfg);
    if (return_code != 0)
    {
        return return_code;
    }

    // Second part: Executing core of L4 scanner
    return_code = run_scanner(&cfg);
    if (return_code != 0)
    {
        return return_code;
    }

    return EX_OK;
}