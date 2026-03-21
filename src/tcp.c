#include "tcp.h"

int send_tcp_syn_v4(int sock, struct sockaddr_in *dest, struct sockaddr_in *src, int port,
                    uint16_t src_port)
{
    // Packet contains IP header (L3) with TCP header (L4)
    char packet[sizeof(struct iphdr) + sizeof(struct tcphdr)];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip_header = (struct iphdr *)packet;
    struct tcphdr *tcp_header = (struct tcphdr *)(packet + sizeof(struct iphdr));

    // --- IP-header ---
    ip_header->version = 4;                                                   // Version IPV4
    ip_header->ihl = 5;                                                       // 5*4 B = 20B
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr)); // Big Endian
    ip_header->id = htons(rand());            // Random Identif. number of packet
    ip_header->frag_off = 0;                  // Without fragmentation
    ip_header->ttl = IP_DEFAULT_TTL;          // linux standard (time to live)
    ip_header->protocol = IPPROTO_TCP;        // Inside IP header is TCP header
    ip_header->saddr = src->sin_addr.s_addr;  // Source address
    ip_header->daddr = dest->sin_addr.s_addr; // Destination address
    ip_header->check = 0;
    ip_header->check = htons(calculate_checksum((uint16_t *)ip_header, sizeof(struct iphdr)));

    // --- TCP-header ---
    tcp_header->source = htons(src_port);           // Scanning port
    tcp_header->dest = htons(port);                 // Destination port (CLOSED ? / OPEN ? / ...)
    tcp_header->seq = htonl(rand());                // Sequence number, if port responds, we will
    tcp_header->doff = 5;                           //  obtain NUM = seq + 1
    tcp_header->syn = 1;                            // SYN scanning allowed
    tcp_header->window = htons(TCP_DEFAULT_WINDOW); // Window size
    tcp_header->check = 0;                          // Checksum will be calculated later

    // --- Pseudo-Header v4 ---
    struct pseudo_header_ipv4 psh_4;
    psh_4.source_address = src->sin_addr.s_addr;     // Source address
    psh_4.dest_address = dest->sin_addr.s_addr;      // Destination address
    psh_4.placeholder = 0;                           // Reserved buff
    psh_4.protocol = IPPROTO_TCP;                    // TCP prot.
    psh_4.tcp_length = htons(sizeof(struct tcphdr)); // Length of TCP segment

    // Connection of Pseudo Header with TCP Header
    char builder[sizeof(struct pseudo_header_ipv4) + sizeof(struct tcphdr)];
    memcpy(builder, (char *)&psh_4, sizeof(struct pseudo_header_ipv4));
    memcpy(builder + sizeof(struct pseudo_header_ipv4), tcp_header, sizeof(struct tcphdr));

    // Checksum calculation
    tcp_header->check = htons(calculate_checksum((uint16_t *)builder, sizeof(builder)));

    // Sending packet
    if (sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)dest,
               sizeof(struct sockaddr_in)) < 0)
    {
        fprintf(stderr, "Error: sendto (IPv4) failed for port %d\n", port);
        return EX_OSERR;
    }
    return 0;
}
// ==========================================================================

// ==========================================================================

int send_tcp_syn_v6(int sock, struct sockaddr_in6 *dest, struct sockaddr_in6 *src, int port,
                    uint16_t src_port)
{
    // Buffer contains only TCP header
    char packet[sizeof(struct tcphdr)];
    memset(packet, 0, sizeof(packet));

    struct tcphdr *tcp_header = (struct tcphdr *)packet;

    // --- TCP-Header ---
    tcp_header->source = htons(src_port);           // Source port
    tcp_header->dest = htons(port);                 // Destination port
    tcp_header->seq = htonl(rand());                // Sequence number, if port responds, we will
    tcp_header->doff = 5;                           //  obtain NUM = seq + 1
    tcp_header->syn = 1;                            // SYN scanning allowed
    tcp_header->window = htons(TCP_DEFAULT_WINDOW); // Window size
    tcp_header->check = 0;                          // Checksum will be calculated later

    // --- Pseudo-Header v6 ---
    struct pseudo_header_ipv6 psh_6;
    memset(&psh_6, 0, sizeof(psh_6));
    psh_6.source_address = src->sin6_addr;       // Source address
    psh_6.dest_address = dest->sin6_addr;        // Destination address
    psh_6.next_header = IPPROTO_TCP;             // Next protocol
    psh_6.length = htonl(sizeof(struct tcphdr)); // Length of TCP segment

    // Connection of Pseudo Header with TCP header
    char builder[sizeof(struct pseudo_header_ipv6) + sizeof(struct tcphdr)];
    memcpy(builder, (char *)&psh_6, sizeof(struct pseudo_header_ipv6));
    memcpy(builder + sizeof(struct pseudo_header_ipv6), tcp_header, sizeof(struct tcphdr));

    // Calculation of checksum
    tcp_header->check = htons(calculate_checksum((uint16_t *)builder, sizeof(builder)));

    // Sending packet
    if (sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)dest,
               sizeof(struct sockaddr_in6)) < 0)
    {
        fprintf(stderr, "Error: sendto (IPv6) failed for port %d\n", port);
        return EX_OSERR;
    }
    return 0;
}