#define _POSIX_C_SOURCE 200112L // TODO: vymazat neskor (kvoli VSc chybam inak je v MF)

#include "scanner.h"            // TODO: perror

int run_scanner(struct Config *cfg){
    int tcp_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);  // Vytvorenie socketov
    int udp_sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);

    if (tcp_sock < 0 || udp_sock < 0) {
        perror("socket");
        return 1;
    }

    struct addrinfo *result, hints, *rider;
    int status;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_RAW;

    if ((status = getaddrinfo(cfg->host, NULL, &hints, &result)) != 0) {
        return 6; // TODO:ERROR
    }

    for (rider = result; rider != NULL; rider = rider->ai_next) {
        char ip_str[INET6_ADDRSTRLEN]; // IPV6 ma max lenght 45 znakov
        if (rider->ai_family == AF_INET){
            struct sockaddr_in *ipv4 = (struct sockaddr_in *)rider->ai_addr;
            inet_ntop(AF_INET, &(ipv4->sin_addr), ip_str, sizeof(ip_str));
        }
        else if (rider->ai_family == AF_INET6){
            struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)rider->ai_addr;
            inet_ntop(AF_INET6, &(ipv6->sin6_addr), ip_str, sizeof(ip_str));
        }
        
        for (int i = 0; i < cfg->tcp_cnt; i++){
            scan_tcp_port(tcp_sock, ip_str, cfg->tcp_ports[i]);
        }
        
        for (int i = 0; i < cfg->udp_cnt; i++){
            //scan_udp_port(udp_sock, ip_str, cfg->udp_ports[i]);
        }
    }
    
    freeaddrinfo(result);
    return 0;
}

int scan_tcp_port(int tcp_sock, const char *ip, int port){
    char packet[4096];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip_header = (struct iphdr *) packet;  // najprv IPhlavicka potom TCP hlavicka
    struct tcphdr *tcp_header = (struct tcphdr *) (packet + sizeof(struct iphdr));
    ip_header->ihl = 5;
    ip_header->version = 4;
    ip_header->tos = 0;
    ip_header->tot_len = sizeof(struct iphdr) + sizeof(struct tcphdr);
    ip_header->id = htons(54321);
    ip_header->frag_off = 0;
    ip_header->ttl = 64;
    ip_header->protocol = IPPROTO_TCP;
    ip_header->check = 0;

    ip_header->saddr = inet_addr("127.0.0.1");
    ip_header->daddr = inet_addr(ip);

    tcp_header->source = htons(12345);
    tcp_header->dest = htons(port);
    tcp_header->seq = 0;
    tcp_header->ack_seq = 0;
    tcp_header->doff = 5;

    tcp_header->syn = 1;

    tcp_header->window = htons(65535);
    tcp_header->check = 0;
    tcp_header->urg_ptr = 0;

    struct sockaddr_in dest;

    dest.sin_family = AF_INET;
    dest.sin_port = htons(port);
    dest.sin_addr.s_addr = inet_addr(ip);

    int one = 1;
    setsockopt(tcp_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
    sendto(tcp_sock,
       packet,
       sizeof(struct iphdr) + sizeof(struct tcphdr),
       0,
       (struct sockaddr *)&dest,
       sizeof(dest));

    printf("scanning %s:%d\n", ip, port);
    return 0;
}

/*
int scan_udp_port(int udp_sock, const char *ip, int port){
    printf("scanning %s:%d\n", ip, port);
    return 0;
}
*/