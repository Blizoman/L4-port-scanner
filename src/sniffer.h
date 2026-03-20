/**
 * @file        sniffer.h/.c
 * @brief       PCAP packet processing and analysis
 * @author      Andrej Bližnák (xblizna00)
 * @date        2026
 * @details     Contains the callback function for pcap_dispatch. Analyzes
 * incoming TCP and UDP packets to determine port states.
 */
#ifndef SNIFFER_H
#define SNIFFER_H

#include <net/ethernet.h>
#include <netinet/ether.h>
#include <netinet/icmp6.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <pcap.h>

#include "common.h"

// --- PACKET AND PORT Data Storages ---

/**
 * Data passed to the packet handler (pcap_dispatch callback).
 * We need these to know what to look for and where to save it.
 */
struct packet_args
{
    struct port_result *result; // Final result structure
    int datalink;               // Type of link layer
    uint16_t src_port;          // Source port for comparison
};

/**
 * Stores the final result of one packet analysis.
 */
struct port_result
{
    int port;
    int state;
    int protocol;
};

// --- PACKET CALLBACK FUNCTION ---

/**
 * This function is called by pcap for every captured packet.
 * It peels off the headers (Ethernet, IP, TCP/UDP/ICMP) and
 * checks if the packet is a response to our scan.
 * * @param args Pointer to our packet_args struct.
 * @param header Info about the captured packet (length, timestamp).
 * @param packet The raw bytes of the packet.
 */
void process_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);

#endif