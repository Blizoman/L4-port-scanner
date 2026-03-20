#ifndef SNIFFER_H
#define SNIFFER_H


#include <netinet/ether.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <net/ethernet.h>
#include <pcap.h>
#include <sysexits.h>

struct packet_args {
    struct port_result *result;
    int datalink;
    uint16_t src_port;
};

struct port_result {
    int port;
    int state;
    int protocol;
};

void process_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);

#endif