#ifndef UDP_H
#define UDP_H

#include <netinet/in.h>
#include <netinet/ip.h> // tieto move potom do custom files
#include <netinet/udp.h>
#include <stdlib.h>
#include <sysexits.h>

#include "net_utils.h"

int send_udp_v4(int sock, struct sockaddr_in *dest, struct sockaddr_in *src, int port, uint16_t src_port);

int send_udp_v6(int sock, struct sockaddr_in6 *dest, struct sockaddr_in6 *src, int port, uint16_t src_port);

#endif