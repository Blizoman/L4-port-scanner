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
#include <signal.h>
#include <sysexits.h>
#include <errno.h>


#include "config.h"
#include "net_utils.h"
#include "tcp.h"
#include "udp.h"
#include "sniffer.h"

extern volatile sig_atomic_t stop_scanner;
extern pcap_t *pcap_ptr;

int run_scanner(struct Config *cfg);

int wait_for_port_response(
	pcap_t *handle,
	int port,
	int protocol,
	int timeout_ms,
	int datalink,
	uint16_t src_port
);

void handle_signal(int signal);
#endif