#ifndef SCANNER_H
#define SCANNER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h> 
#include <stdbool.h>
#include <netdb.h>
#include <arpa/inet.h> 
#include <sys/socket.h>
#include <unistd.h>
#include <sys/time.h>


#include "config.h"
#include "net_utils.h"
#include "tcp.h"
#include "udp.h"
#include "sniffer.h"

int run_scanner(struct Config *cfg);

int wait_for_port_response(pcap_t *handle, int port, int protocol, int timeout_ms);


//int scan_udp_port(int udp_sock, const char *ip, int port);
#endif