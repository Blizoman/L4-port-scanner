#ifndef TCP_H
#define TCP_H

#include <netinet/in.h>
#include <netinet/ip.h> // tieto move potom do custom files
#include <netinet/tcp.h>
#include <stdlib.h>
#include <sysexits.h>

#include "net_utils.h"

int send_tcp_syn_v4(int sock, struct sockaddr_in *dest, struct sockaddr_in *src, int port, uint16_t src_port);

int send_tcp_syn_v6(int sock, struct sockaddr_in6 *dest, struct sockaddr_in6 *src, int port, uint16_t src_port);

#endif