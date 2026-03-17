#ifndef NET_UTILS_H
#define NET_UTILS_H

#include <ifaddrs.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <stdio.h>
#include <pcap.h>
#include <sysexits.h>

struct pseudo_header_ipv4 {
    uint32_t source_address;    // 4B size
    uint32_t dest_address;
    uint8_t placeholder;        // zero-padd. 1B
    uint8_t protocol;
    uint16_t tcp_length;
};

struct pseudo_header_ipv6 {
    struct in6_addr source_address;   // 16B size
    struct in6_addr dest_address;     
    uint32_t length;          
    uint8_t placeholder[3];     // zero-padding 3B
    uint8_t next_header;       
};

int get_interface_ip(const char *interface, int family, struct sockaddr_storage *result);

uint16_t calculate_checksum(void *addr, int len);

#endif