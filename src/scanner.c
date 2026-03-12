#define _POSIX_C_SOURCE 200112L // TODO: vymazat neskor (kvoli VSc chybam inak je v MF)

#include "scanner.h"            // TODO: perror

int run_scanner(struct Config *cfg){
    struct addrinfo *result, hints, *rider;
    int status;

    if ((status = getaddrinfo(cfg->host, NULL, &hints, &result)) != 0) {
        return 6; // TODO: ERROR
    }

    for (rider = result; rider != NULL; rider = rider->ai_next) {
        struct sockaddr_storage src_addr;   //source adresa
        if (fill_source_address(cfg->interface, rider->ai_family, &src_addr) != 0) {
            continue; // Tento interface nema adresu pre protokol
        }
        
        for (int i = 0; i < cfg->tcp_cnt; i++){
            scan_tcp_port(cfg, rider, &src_addr, cfg->tcp_ports[i]);
        }
        
        for (int i = 0; i < cfg->udp_cnt; i++){
            //scan_udp_port(, cfg->udp_ports[i]);
        }
    }
    
    freeaddrinfo(result);
    return 0;
}

int scan_tcp_port(int tcp_sock, const char *ip, int port){
    char packet[sizeof(struct iphdr) + sizeof(struct tcphdr)];
    memset(packet, 0, sizeof(packet));

    //Setup first je IP hlavicka az potom TCP 
    struct iphdr *ip_header = (struct iphdr *) packet;
    struct tcphdr *tcp_header = (struct tcphdr *) (packet + sizeof(struct iphdr));

    ip_header->version = 4; // verzia IPV4
    ip_header->ihl = 5; // 5*4 B = 20B
    ip_header->tos = 0; // default
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr)); // big endian
    ip_header->id = htons(rand());  // nahodne (found rand() or 54321)
    ip_header->frag_off = 0; // bez fragmentacie
    ip_header->ttl = 64; //linux standard (time to live)
    ip_header->protocol = IPPROTO_TCP;  // nasledovnik TCP header
    ip_header->saddr = source_ip;
    ip_header->daddr = inet_addr(ip);
    ip_header->check = 0;   


    printf("scanning %s:%d\n", ip, port);
    return 0;
}

/*
int scan_udp_port(int udp_sock, const char *ip, int port){
    printf("scanning %s:%d\n", ip, port);
    return 0;
}
*/