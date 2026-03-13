#ifndef SCANNER_H
#define SCANNER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h> 
#include <netdb.h>
#include <arpa/inet.h> 
#include <sys/socket.h>
#include <unistd.h>


#include "config.h"
#include "net_utils.h"
#include "tcp.h"

int run_scanner(struct Config *cfg);

int scan_tcp_port(int tcp_sock, const char *ip, int port);

//int scan_udp_port(int udp_sock, const char *ip, int port);
#endif