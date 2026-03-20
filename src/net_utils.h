/**
 * @file        net_utils.h/.c
 * @brief       Network utility functions for IPK L4 Scanner
 * @author      Andrej Bližnák (xblizna00)
 * @date        2026
 * @details     This file contains helper functions for resolving network
 * interface IP addresses and calculating standard Internet
 * checksums for raw sockets.
 */

#ifndef NET_UTILS_H
#define NET_UTILS_H

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <pcap.h>
#include <sys/types.h>

#include "common.h"

// --- PSEUDO HEADERS (For TCP/UDP Checksums) ---

/**
 * IPv4 Pseudo Header
 * Required by RFC 793 and RFC 768 for TCP and UDP checksum calculations.
 */
struct pseudo_header_ipv4
{
    uint32_t source_address; // 4B Source IP
    uint32_t dest_address;   // 4B Destination IP
    uint8_t placeholder;     // 1B Zero-padding
    uint8_t protocol;        // 1B Protocol type (IPPROTO_*(TCP/UDP))
    uint16_t tcp_length;     // 2B Length of the TCP segment
};

/**
 * IPv6 Pseudo Header
 * Required by RFC 8200 for TCP/UDP checksum calculations.
 */
struct pseudo_header_ipv6
{
    struct in6_addr source_address; // 16B Source IPv6
    struct in6_addr dest_address;   // 16B Destination IPv6
    uint32_t length;                // 4B Packet Length
    uint8_t placeholder[3];         // 3B Zero-padding
    uint8_t next_header;            // 1B Next Header (Protocol)
};

// --- UTILITY FUNCTIONS ---

/**
 * Gets the IP of a network interface.
 * Iterates trough all available interfaces with getifaddrs().
 * @param interface Name of the interface ("eth0", "lo", ...).
 * @param family Type of address (AF_INET for IPv4, AF_INET6 for IPv6).
 * @param result Where the found IP is stored.
 * @return 0 on success, EX_OSERR or -1 if something went wrong.
 */
int get_interface_ip(const char *interface, int family, struct sockaddr_storage *result);

/**
 * Calculates the standard Internet Checksum (RFC 1071).
 * Used for IP, TCP, and UDP headers to check if datas are ok.
 * It "sums" 16-bit words, folds and extra carry, and flips all bits.
 *
 * @param addr Pointer to the start of the data buffer.
 * @param len Length of the data in bytes.
 * @return The calculated 16-bit checksum.
 */
uint16_t calculate_checksum(void *addr, int len);

#endif