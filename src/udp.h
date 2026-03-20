/**
 * @file        udp.h/.c
 * @brief       UDP packet crafting and transmission
 * @author      Andrej Bližnák (xblizna00)
 * @date        2026
 * @details     Provides functions to manually construct and send raw IPv4
 * and IPv6 TCP SYN packets for stealth port scanning.
 */

#ifndef UDP_H
#define UDP_H

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>

#include "common.h"
#include "net_utils.h"

// --- UDP FUNCTIONS ---

/**
 * Crafts and sends a raw UDP packet of type IPv4.
 * @param sock Raw socket file descriptor (AF_INET, SOCK_RAW, IPPROTO_UDP).
 * @param dest Pointer to the destination sockaddr_in structure.
 * @param src Pointer to the source sockaddr_in structure.
 * @param port The target destination UDP port.
 * @param src_port The source UDP port to use.
 * @return 0 on success, EX_OSERR on sendto() failure.
 */
int send_udp_v4(int sock, struct sockaddr_in *dest, struct sockaddr_in *src, int port,
                uint16_t src_port);

/**
 * Crafts and sends a raw UDP packet of type IPv6.
 * @param sock Raw socket file descriptor (AF_INET6, SOCK_RAW, IPPROTO_UDP).
 * @param dest Pointer to the destination sockaddr_in6 structure.
 * @param src Pointer to the source sockaddr_in6 structure.
 * @param port The target destination UDP port.
 * @param src_port The source UDP port to use.
 * @return 0 on success, EX_OSERR on sendto() failure.
 */
int send_udp_v6(int sock, struct sockaddr_in6 *dest, struct sockaddr_in6 *src, int port,
                uint16_t src_port);

#endif