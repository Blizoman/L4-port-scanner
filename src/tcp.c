#include "tcp.h"

int send_tcp_syn_v4(int sock, struct sockaddr_in *dest, struct sockaddr_in *src, int port) {
    char packet[sizeof(struct iphdr) + sizeof(struct tcphdr)];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip_header = (struct iphdr *) packet;
    struct tcphdr *tcp_header = (struct tcphdr *) (packet + sizeof(struct iphdr));


    // IP-header
    ip_header->version = 4; // verzia IPV4
    ip_header->ihl = 5; // 5*4 B = 20B
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr)); // big endian
    ip_header->id = htons(rand());  // nahodne (found rand() or 54321)
    ip_header->frag_off = 0; // bez fragmentacie
    ip_header->ttl = 64; //linux standard (time to live)
    ip_header->protocol = IPPROTO_TCP;  // nasledovnik TCP header
    ip_header->saddr = src->sin_addr.s_addr;
    ip_header->daddr = dest->sin_addr.s_addr;
    ip_header->check = 0;
    ip_header->check = calculate_checksum((uint16_t *)ip_header, sizeof(struct iphdr));
    
    // TCP-header
    tcp_header->source = htons((rand() % 65535) + 1); // kovli nulovemu portu
    tcp_header->dest = htons(port);
    tcp_header->seq = htonl(rand());
    tcp_header->doff = 5;
    tcp_header->syn = 1;   // syn scan true
    tcp_header->window = htons(5840);
    tcp_header->check = 0;

    struct pseudo_header_ipv4 psh_4;
    psh_4.source_address = src->sin_addr.s_addr;
    psh_4.dest_address = dest->sin_addr.s_addr;
    psh_4.placeholder = 0;
    psh_4.protocol = IPPROTO_TCP;
    psh_4.tcp_length = htons(sizeof(struct tcphdr));

    // Zlepenie pseudo-headeru s TCP-headerom
    char builder[sizeof(struct pseudo_header_ipv4) + sizeof(struct tcphdr)];

    memcpy(builder, (char*)&psh_4, sizeof(struct pseudo_header_ipv4));
    memcpy(builder+ sizeof(struct pseudo_header_ipv4), tcp_header, sizeof(struct tcphdr));

    tcp_header->check = calculate_checksum((uint16_t *)builder, sizeof(builder));

    if(sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)dest, sizeof(struct sockaddr_in)) < 0){
        fprintf(stderr, "Error: sendto (IPv4) failed for port %d\n", port);
        return EX_OSERR;
    }
    return 0;
}

int send_tcp_syn_v6(int sock, struct sockaddr_in6 *dest, struct sockaddr_in6 *src, int port) {
    char packet[sizeof(struct tcphdr)];
    memset(packet, 0, sizeof(packet));

    struct tcphdr *tcp_header = (struct tcphdr *)packet;

    tcp_header->source = htons((rand() % 65535) + 1); // kovli nulovemu portu
    tcp_header->dest = htons(port);
    tcp_header->seq = htonl(rand());
    tcp_header->doff = 5;
    tcp_header->syn = 1;   // syn scan true
    tcp_header->window = htons(5840);
    tcp_header->check = 0;

    struct pseudo_header_ipv6 psh_6;
    memset(&psh_6, 0, sizeof(psh_6));
    psh_6.source_address = src->sin6_addr;
    psh_6.dest_address = dest->sin6_addr;
    psh_6.next_header = IPPROTO_TCP;
    psh_6.length = htonl(sizeof(struct tcphdr));

    char builder[sizeof(struct pseudo_header_ipv6) + sizeof(struct tcphdr)];
    memcpy(builder, (char*)&psh_6, sizeof(struct pseudo_header_ipv6));
    memcpy(builder+ sizeof(struct pseudo_header_ipv6), tcp_header, sizeof(struct tcphdr));

    tcp_header->check = calculate_checksum((uint16_t *)builder, sizeof(builder));

    if(sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)dest, sizeof(struct sockaddr_in6)) < 0){
        fprintf(stderr, "Error: sendto (IPv6) failed for port %d\n", port);
        return EX_OSERR;
    }
    return 0;
}