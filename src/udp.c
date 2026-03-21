#include "udp.h"

int send_udp_v4(int sock, struct sockaddr_in *dest, struct sockaddr_in *src, int port,
                uint16_t src_port)
{
    // Packet contains IP header (L3) with UDP header (L4)
    char packet[sizeof(struct iphdr) + sizeof(struct udphdr)];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip_header = (struct iphdr *)packet;
    struct udphdr *udp_header = (struct udphdr *)(packet + sizeof(struct iphdr));

    // --- IP-header ---
    ip_header->version = 4;                                                   // Version IPv4
    ip_header->ihl = 5;                                                       // 5*4 B = 20B
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr)); // Big Endian
    ip_header->id = htons(rand());            // Random Identif. number of packet
    ip_header->frag_off = 0;                  // Without fragmentation
    ip_header->ttl = IP_DEFAULT_TTL;          // linux standard (time to live)
    ip_header->protocol = IPPROTO_UDP;        // Inside IP header is UDP header
    ip_header->saddr = src->sin_addr.s_addr;  // Source address
    ip_header->daddr = dest->sin_addr.s_addr; // Destination address
    ip_header->check = 0;
    ip_header->check = htons(calculate_checksum((uint16_t *)ip_header, sizeof(struct iphdr)));

    // --- UDP-Header ---
    udp_header->source = htons(src_port);           // Source address
    udp_header->dest = htons(port);                 // Destination address
    udp_header->len = htons(sizeof(struct udphdr)); // Lenth of UDP segment
    udp_header->check = 0;

    // Sending a packet
    if (sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)dest,
               sizeof(struct sockaddr_in)) < 0)
    {
        fprintf(stderr, "Error: sendto (UDP v4) failed for port %d\n", port);
        return EX_OSERR;
    }
    return 0;
}
// ==========================================================================

// ==========================================================================

int send_udp_v6(int sock, struct sockaddr_in6 *dest, struct sockaddr_in6 *src, int port,
                uint16_t src_port)
{
    // Buffer contains only UDP header
    char packet[sizeof(struct udphdr)];
    memset(packet, 0, sizeof(packet));

    struct udphdr *udp_header = (struct udphdr *)packet;

    // --- UDP-Header ---
    udp_header->source = htons(src_port);           // Source port
    udp_header->dest = htons(port);                 // Destination port
    udp_header->len = htons(sizeof(struct udphdr)); // Length of UDP segment
    udp_header->check = 0;

    // --- Pseudo-Header v6 ---
    struct pseudo_header_ipv6 psh_6;
    memset(&psh_6, 0, sizeof(psh_6));
    psh_6.source_address = src->sin6_addr;       // Source address
    psh_6.dest_address = dest->sin6_addr;        // Destination address
    psh_6.next_header = IPPROTO_UDP;             // Next protocol
    psh_6.length = htonl(sizeof(struct udphdr)); // Length of UDP segment

    // Connection of Pseudo Header with UDP header
    char builder[sizeof(struct pseudo_header_ipv6) + sizeof(struct udphdr)];
    memcpy(builder, (char *)&psh_6, sizeof(struct pseudo_header_ipv6));
    memcpy(builder + sizeof(struct pseudo_header_ipv6), udp_header, sizeof(struct udphdr));

    // Calculation of checksum
    udp_header->check = htons(calculate_checksum((uint16_t *)builder, sizeof(builder)));

    // Sending packet
    if (sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)dest,
               sizeof(struct sockaddr_in6)) < 0)
    {
        fprintf(stderr, "Error: sendto (UDP v6) failed for port %d\n", port);
        return EX_OSERR;
    }
    return 0;
}