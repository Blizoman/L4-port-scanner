#define _POSIX_C_SOURCE 200112L // TODO: vymazat neskor (kvoli VSc chybam inak je v MF)

#include "scanner.h"            // TODO: perror

int wait_for_port_response(pcap_t *handle, int port, int protocol, int timeout_ms) {
    struct port_result result = {0, 0, 0};
    struct timeval start, now;
    gettimeofday(&start, NULL);
    bool running = true;

    while (running) {
        gettimeofday(&now, NULL);
        long elapsed = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_usec - start.tv_usec) / 1000;
        
        if (elapsed >= timeout_ms) {
            running = false;
        }
        
        result.port = -1;
        while (pcap_dispatch(handle, 1, process_packet, (u_char *)&result) > 0) {
            if (result.port == port && result.protocol == protocol) {
                return result.state;
            }
        }
        usleep(1000);
    }
    return 2; // FILTERED
}

int run_scanner(struct Config *cfg) {
    struct addrinfo *result, hints, *rider;
    memset(&hints, 0, sizeof(hints));

    hints.ai_family = AF_UNSPEC;   // IPv4/6
    hints.ai_socktype = SOCK_RAW;

    if ((getaddrinfo(cfg->host, NULL, &hints, &result)) != 0) { return 6; }// TODO: ERROR}

    char err_buf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(cfg->interface, BUFSIZ, 1, 1, err_buf);
    if (handle == NULL) { return 1;} // TODO: err

    // Filter na random veci nezujimave for us
    struct bpf_program fp;  
    if (pcap_compile(handle, &fp, "tcp or icmp or icmp6", 0, PCAP_NETMASK_UNKNOWN) == 0) {
        pcap_setfilter(handle, &fp);
    }

    pcap_setnonblock(handle, 1, err_buf);

    char *states[] = {"open", "closed", "filtered"};

    ///////////////////////////////////////////////////////////////////////////////
    ///////////////////////////////////////////////////////////////////////////////
    for (rider = result; rider != NULL; rider = rider->ai_next) {
        struct sockaddr_storage src_addr;   //source adresa
        char ip_str[INET6_ADDRSTRLEN];

        if (get_interface_ip(cfg->interface, rider->ai_family, &src_addr) != 0) {
            continue; // Tento interface nema adresu pre protokol
        }
        
        int tcp_sock = socket(rider->ai_family, SOCK_RAW, IPPROTO_TCP);
        int udp_sock = socket(rider->ai_family, SOCK_RAW, IPPROTO_UDP);

        if (tcp_sock < 0 || udp_sock < 0) {
            // TODO: perror
            if (tcp_sock >= 0) { close(tcp_sock);}
            if (udp_sock >= 0) { close(udp_sock);}
            continue;
        }

        // IPv4 buildi custom header
        if (rider->ai_family == AF_INET) {
            int one = 1;
            setsockopt(tcp_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
            setsockopt(udp_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
            inet_ntop(AF_INET, &((struct sockaddr_in *)rider->ai_addr)->sin_addr, ip_str, sizeof(ip_str));
        }
        else{
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)rider->ai_addr)->sin6_addr, ip_str, sizeof(ip_str));
        }

        
        // TCP
        for (int i = 0; i < cfg->tcp_cnt; i++) {
            int port = cfg->tcp_ports[i];
            int state = 2;
            for (int retry = 0; retry < 2; retry++){
                if (rider->ai_family == AF_INET) {
                    send_tcp_syn_v4(tcp_sock, (struct sockaddr_in *)rider->ai_addr, 
                                    (struct sockaddr_in *)&src_addr, cfg->tcp_ports[i]);
                } else {
                    send_tcp_syn_v6(tcp_sock, (struct sockaddr_in6 *)rider->ai_addr, 
                                    (struct sockaddr_in6 *)&src_addr, cfg->tcp_ports[i]);
                }
                state = wait_for_port_response(handle, port, IPPROTO_TCP, cfg->timeout_ms);
                if (state != 2) { break;} // Dostali sme open/closed, netreba retry
            }
            printf("%s %d tcp %s\n", ip_str, port, states[state]);
        }

        // UDP
        for (int i = 0; i < cfg->udp_cnt; i++) {
            int port = cfg->udp_ports[i];
            if (rider->ai_family == AF_INET) {
                send_udp_v4(udp_sock, (struct sockaddr_in *)rider->ai_addr, 
                            (struct sockaddr_in *)&src_addr, cfg->udp_ports[i]);
            } else {
                send_udp_v6(udp_sock, (struct sockaddr_in6 *)rider->ai_addr, 
                            (struct sockaddr_in6 *)&src_addr, cfg->udp_ports[i]);
            }
            int state = wait_for_port_response(handle, port, IPPROTO_UDP, cfg->timeout_ms);
            if (state == 2) { state = 0;}
            printf("%s %d udp %s\n", ip_str, port, states[state]);
        }

        // 5. Cleanup po každej IP adrese
        close(tcp_sock);
        close(udp_sock);
    }

    pcap_close(handle);
    freeaddrinfo(result);
    return 0;
}
