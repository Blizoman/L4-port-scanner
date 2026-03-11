#ifndef SCANNER_H
#define SCANNER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h> 
#include <netdb.h>
#include <arpa/inet.h> 
#include <sys/socket.h>

#include "config.h"

int run_scanner(struct Config *cfg);

#endif