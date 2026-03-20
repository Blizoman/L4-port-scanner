#define _POSIX_C_SOURCE 200112L // TODO: vymazat neskor (kvoli VSc chybam inak je v MF)

#include "scanner.h"            // TODO: perror

volatile sig_atomic_t stop_scanner = 0;
pcap_t *pcap_ptr = NULL;

void handle_signal(int signal) {
    (void)signal;
    stop_scanner = 1;
    if (pcap_ptr) {
        pcap_breakloop(pcap_ptr);
    }
}

int wait_for_port_response(
    pcap_t *handle,
    int port,
    int protocol,
    int timeout_ms,
    int datalink,
    uint16_t src_port
) {
    struct port_result result = {0, 0, 0};
    struct packet_args pkt_args = {&result, datalink, src_port};
    struct timeval start, now;
    gettimeofday(&start, NULL);

    while (!stop_scanner) {
        gettimeofday(&now, NULL);
        long elapsed = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_usec - start.tv_usec) / 1000;
        
        if (elapsed >= timeout_ms) { break;}
        
        result.port = -1;
        while (pcap_dispatch(handle, 1, process_packet, (u_char *)&pkt_args) > 0) {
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

    // DNS resolution
    if ((getaddrinfo(cfg->host, NULL, &hints, &result)) != 0) {
        fprintf(stderr, "Error: failed to resolve hostname '%s'\n", cfg->host);
        return EX_NOHOST;
    }

    // PCAP Open
    char err_buf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(cfg->interface, BUFSIZ, 1, 1, err_buf);
    if (handle == NULL) {
        fprintf(stderr, "Error: failed to open interface '%s': %s\n", cfg->interface, err_buf);
        freeaddrinfo(result);
        return EX_OSERR;
    }

    // Typ linky
    int datalink = pcap_datalink(handle);

    // Signaly a Glob. handle
    pcap_ptr = handle;
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    pcap_setnonblock(handle, 1, err_buf);
    // States of ports
    char *states[] = {"open", "closed", "filtered"};
    uint16_t tcp_src_port = (uint16_t)(40000 + (getpid() % 20000));
    uint16_t udp_src_port = (uint16_t)(tcp_src_port + 1);

    ///////////////////////////////////////////////////////////////////////////////
    ///////////////////////////////////////////////////////////////////////////////
    for (rider = result; rider != NULL && !stop_scanner; rider = rider->ai_next) {
        struct sockaddr_storage src_addr;   //source adresa
        char ip_str[INET6_ADDRSTRLEN];

        if (get_interface_ip(cfg->interface, rider->ai_family, &src_addr) != 0) {
            continue; // Tento interface nema adresu pre protokol
        }
        
        int tcp_sock = socket(rider->ai_family, SOCK_RAW, IPPROTO_TCP);
        int udp_sock = socket(rider->ai_family, SOCK_RAW, IPPROTO_UDP);

        if (tcp_sock < 0 || udp_sock < 0) {
            if (tcp_sock >= 0) { close(tcp_sock);}
            if (udp_sock >= 0) { close(udp_sock);}
            

            if (errno == EACCES || errno == EPERM) {
                fprintf(stderr, "Error: Root privileges required for raw sockets.\n");
                freeaddrinfo(result); 
                pcap_close(handle);
                return EX_NOPERM; 
            } else {
                fprintf(stderr, "Error: System failed to create raw sockets (errno: %d).\n", errno);
                freeaddrinfo(result);
                pcap_close(handle);
                return EX_OSERR;
            }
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

        char filter_exp[256];
        if (rider->ai_family == AF_INET) {
            snprintf(filter_exp, sizeof(filter_exp), "src host %s and (tcp dst port %u or icmp)", ip_str, tcp_src_port);
        } else {
            snprintf(filter_exp, sizeof(filter_exp), "src host %s and (tcp dst port %u or icmp6)", ip_str, tcp_src_port);
        }

        struct bpf_program fp;
        if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
            fprintf(stderr, "Error: pcap filter compile failed: %s\n", pcap_geterr(handle));
            close(tcp_sock);
            close(udp_sock);
            freeaddrinfo(result);
            pcap_close(handle);
            return EX_SOFTWARE;
        }

        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "Error: pcap filter set failed: %s\n", pcap_geterr(handle));
            pcap_freecode(&fp);
            close(tcp_sock);
            close(udp_sock);
            freeaddrinfo(result);
            pcap_close(handle);
            return EX_SOFTWARE;
        }
        pcap_freecode(&fp);
        
        // TCP
        for (int i = 0; i < cfg->tcp_cnt && !stop_scanner; i++) {
            int port = cfg->tcp_ports[i];
            int state = 2;
            int res = 0;
            for (int retry = 0; retry < 2 && !stop_scanner; retry++){
                if (rider->ai_family == AF_INET) {
                    res = send_tcp_syn_v4(tcp_sock, (struct sockaddr_in *)rider->ai_addr, 
                                    (struct sockaddr_in *)&src_addr, cfg->tcp_ports[i], tcp_src_port);
                } 
                else {
                    res = send_tcp_syn_v6(tcp_sock, (struct sockaddr_in6 *)rider->ai_addr, 
                                    (struct sockaddr_in6 *)&src_addr, cfg->tcp_ports[i], tcp_src_port);
                }

                if (res != 0) {
                    close(tcp_sock); 
                    close(udp_sock);
                    freeaddrinfo(result); 
                    pcap_close(handle);
                    return res;
                }

                state = wait_for_port_response(
                    handle,
                    port,
                    IPPROTO_TCP,
                    cfg->timeout_ms,
                    datalink,
                    tcp_src_port
                );
                if (state != 2) { break;} // Dostali sme open/closed, netreba retry
            }
            if (!stop_scanner) {
                printf("%s %d tcp %s\n", ip_str, port, states[state]);
            }
        }

        // UDP
        for (int i = 0; i < cfg->udp_cnt && !stop_scanner; i++) {
            int port = cfg->udp_ports[i];
            int res = 0;
            if (rider->ai_family == AF_INET) {
                res = send_udp_v4(udp_sock, (struct sockaddr_in *)rider->ai_addr, 
                            (struct sockaddr_in *)&src_addr, cfg->udp_ports[i], udp_src_port);
            } 
            else {
                res = send_udp_v6(udp_sock, (struct sockaddr_in6 *)rider->ai_addr, 
                            (struct sockaddr_in6 *)&src_addr, cfg->udp_ports[i], udp_src_port);
            }

            if (res != 0) {
                close(tcp_sock); 
                close(udp_sock);
                freeaddrinfo(result);
                pcap_close(handle);
                return res;
            }

            int state = wait_for_port_response(
                handle,
                port,
                IPPROTO_UDP,
                cfg->timeout_ms,
                datalink,
                udp_src_port
            );
            if (state == 2) { state = 0;}
            if (!stop_scanner){
                printf("%s %d udp %s\n", ip_str, port, states[state]);
            }
        }

        // cleanup
        close(tcp_sock);
        close(udp_sock);
    }

    pcap_close(handle);
    freeaddrinfo(result);
    return 0;
}
