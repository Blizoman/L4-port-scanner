#ifndef PARSER_H
#define PARSER_H


#include <pcap.h>
#include <getopt.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <sysexits.h>

#include "config.h"

int parse_args(int argc, char *argv[], struct Config *cfg);

int parse_ports(const char *arg, int *ports_array, int *count_ptr);

void print_help();

#endif