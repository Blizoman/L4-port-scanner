#define _POSIX_C_SOURCE 200112L // TODO: vymazat neskor (kvoli VSc chybam inak je v MF)

#include "scanner.h"            // TODO: perror

int run_scanner(struct Config *cfg) {
    struct addrinfo *result, hints, *rider;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;   // IPv4/6
    hints.ai_socktype = SOCK_RAW;
    int status;

    if ((status = getaddrinfo(cfg->host, NULL, &hints, &result)) != 0) {
        return 6; // TODO: ERROR
    }

    for (rider = result; rider != NULL; rider = rider->ai_next) {
        struct sockaddr_storage src_addr;   //source adresa
        if (get_interface_ip(cfg->interface, rider->ai_family, &src_addr) != 0) {
            continue; // Tento interface nema adresu pre protokol
        }
        
        int sock = socket(rider->ai_family, SOCK_RAW, IPPROTO_TCP); // zatim TCP sock
        if (sock < 0) {
            // TODO: perror ? 
            continue;
        }

        // IPv4 buildi custom header
        if (rider->ai_family == AF_INET) {
            int one = 1;
            if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
                // TODO: perror ?
                close(sock);
                continue;
            }
        }


        for (int i = 0; i < cfg->tcp_cnt; i++){
            if (rider->ai_family == AF_INET){   //ipv4
                send_tcp_syn_v4(
                    sock,
                    (struct sockaddr_in *)rider->ai_addr, 
                    (struct sockaddr_in *)&src_addr,
                    cfg->tcp_ports[i]
                );
            }
            else if(rider->ai_family == AF_INET6){
                // TODO: send_tcp_syn_v6();
            }

            // TODO: Read res cez pcap
        }
        
        for (int i = 0; i < cfg->udp_cnt; i++){
            //scan_udp_port(, cfg->udp_ports[i]);
        }

        close(sock);
    }
    
    freeaddrinfo(result);
    return 0;
}
