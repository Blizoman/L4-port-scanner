#include "udp.h"

int send_udp_v4(int sock, struct sockaddr_in *dest, struct sockaddr_in *src, int port, uint16_t src_port) {
    char packet[sizeof(struct iphdr) + sizeof(struct udphdr)];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip_header = (struct iphdr *) packet;
    struct udphdr *udp_header = (struct udphdr *) (packet + sizeof(struct iphdr));

    ip_header->version = 4; // verzia IPV4
    ip_header->ihl = 5; // 5*4 B = 20B
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr)); // big endian
    ip_header->id = htons(rand());  // nahodne (found rand() or 54321)
    ip_header->frag_off = 0; // bez fragmentacie
    ip_header->ttl = 64; //linux standard (time to live)
    ip_header->protocol = IPPROTO_UDP;  // nasledovnik TCP header
    ip_header->saddr = src->sin_addr.s_addr;
    ip_header->daddr = dest->sin_addr.s_addr;
    ip_header->check = 0;
    ip_header->check = calculate_checksum((uint16_t *)ip_header, sizeof(struct iphdr));

    udp_header->source = htons(src_port);
    udp_header->dest = htons(port);
    udp_header->len = htons(sizeof(struct udphdr));
    udp_header->check = 0;

    if(sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)dest, sizeof(struct sockaddr_in)) < 0){
        fprintf(stderr, "Error: sendto (UDP v4) failed for port %d\n", port);
        return EX_OSERR;
    }
    return 0;
}

int send_udp_v6(int sock, struct sockaddr_in6 *dest, struct sockaddr_in6 *src, int port, uint16_t src_port) {
    char packet[sizeof(struct udphdr)];
    memset(packet, 0, sizeof(packet));

    struct udphdr *udp_header = (struct udphdr *)packet;

    udp_header->source = htons(src_port);
    udp_header->dest = htons(port);
    udp_header->len = htons(sizeof(struct udphdr));
    udp_header->check = 0;

    struct pseudo_header_ipv6 psh_6;
    memset(&psh_6, 0, sizeof(psh_6));
    psh_6.source_address = src->sin6_addr;
    psh_6.dest_address = dest->sin6_addr;
    psh_6.next_header = IPPROTO_UDP;
    psh_6.length = htonl(sizeof(struct udphdr));

    char builder[sizeof(struct pseudo_header_ipv6) + sizeof(struct udphdr)];
    memcpy(builder, (char*)&psh_6, sizeof(struct pseudo_header_ipv6));
    memcpy(builder+ sizeof(struct pseudo_header_ipv6), udp_header, sizeof(struct udphdr));

    udp_header->check = calculate_checksum((uint16_t *)builder, sizeof(builder));

    if(sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)dest, sizeof(struct sockaddr_in6)) < 0){
        fprintf(stderr, "Error: sendto (UDP v6) failed for port %d\n", port);
        return EX_OSERR;
    }
    return 0;
}