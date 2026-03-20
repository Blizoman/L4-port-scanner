/**
 * @file        parser.h/.c
 * @brief       Command-line arguments parser
 * @author      Andrej Bližnák (xblizna00)
 * @date        2026
 * @details     Parses input arguments using "getopt_long", validates port ranges,
 * and fill the global Config structure.
 */
#ifndef PARSER_H
#define PARSER_H

#include <getopt.h>
#include <pcap.h>

#include "common.h"
#include "config.h"

// --- PARSING FUNCTIONS ---

/**
 * Handle the arguments from the command line and fills the Config struct.
 * If the user runs the scanner just with "-i", it prints all interfaces and exits.
 * @param argc Number of arguments.
 * @param argv Array of arguments.
 * @param cfg Pointer to our config struct.
 * @return 0 if everything is OK, or an error code (like EX_USAGE).
 */
int parse_args(int argc, char *argv[], struct Config *cfg);

/**
 * Takes a string with ports (like "80", "22,80" or "1-100"),
 * checks if they are valid numbers, and saves them to the array.
 * @param arg String with ports from the terminal.
 * @param ports_array Array where we want to save the ports.
 * @param count_ptr Pointer to the current number of savd ports.
 * @return 0 if OK, or EX_USAGE if the input is bad.
 */
int parse_ports(const char *arg, uint16_t *ports_array, size_t *count_ptr);

// --- HELP MENU FUNCTION ---

/**
 * Prints the help message with examples and exits the program.
 */
void print_help();

#endif