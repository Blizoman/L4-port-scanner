#include "scanner.h"

// (in header file)
volatile sig_atomic_t stop_scanner = 0;
pcap_t *pcap_ptr = NULL;

// Signal handler (SIGINT, SIGTERM)
// ==========================================================================

void handle_signal(int signal)
{
    (void)signal;
    stop_scanner = 1; // Flag that stops the program
    if (pcap_ptr)     // when SIGINT or SIGTERM is obtained
    {
        pcap_breakloop(pcap_ptr);
    }
}
// ==========================================================================

// ==========================================================================

int wait_for_port_response(pcap_t *handle, int port, int protocol, int timeout_ms, int datalink,
                           uint16_t src_port)
{
    struct port_result result = {0, 0, 0}; // Result contains (port, protocol, state)
    struct packet_args pkt_args = {&result, datalink, src_port};
    struct timeval start, now;
    gettimeofday(&start, NULL); // Time init

    while (!stop_scanner)
    {
        gettimeofday(&now, NULL);
        long elapsed = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_usec - start.tv_usec) / 1000;

        if (elapsed >= timeout_ms)
        {
            break; // Timeout
        }

        result.port = -1;

        // Packet processing
        while (pcap_dispatch(handle, 1, process_packet, (u_char *)&pkt_args) > 0)
        {
            if (result.port == port && result.protocol == protocol)
            {
                return result.state; // Response found -> OPEN/CLOSED
            }
        }
        usleep(POLL_SLEEP_US); // Polling sleep
    }
    return STATE_FILTERED; // No repsonse found -> FILTERED
}
// ==========================================================================

// ==========================================================================

int run_scanner(struct Config *cfg)
{
    struct addrinfo *result, hints, *rider;
    memset(&hints, 0, sizeof(hints));

    hints.ai_family = AF_UNSPEC;  // IPv4/6 support
    hints.ai_socktype = SOCK_RAW; // Raw headers

    // DNS resolution (hostname resolution/translation of hostname to IP).
    if ((getaddrinfo(cfg->host, NULL, &hints, &result)) != 0)
    {
        fprintf(stderr, "Error: failed to resolve hostname '%s'\n", cfg->host);
        return EX_NOHOST;
    }

    // Opens a network interface for packet capturing.
    char err_buf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(cfg->interface, BUFSIZ, 1, 1, err_buf);
    if (handle == NULL)
    {
        fprintf(stderr, "Error: failed to open interface '%s': %s\n", cfg->interface, err_buf);
        freeaddrinfo(result);
        return EX_OSERR;
    }

    // Type of link
    int datalink = pcap_datalink(handle);

    // Signal hanlers set
    pcap_ptr = handle;
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    // Non-blocking mode
    pcap_setnonblock(handle, 1, err_buf);

    // States of ports
    char *states[] = {"open", "closed", "filtered"};

    // Generation of source ports
    uint16_t tcp_src_port = (uint16_t)(SRC_PORT_BASE + (getpid() % SRC_PORT_SPAN));
    uint16_t udp_src_port = (uint16_t)(tcp_src_port + 1);

    // ==========================================================================
    // Iteration trough all IPv4 and IPv6 adresses
    // ==========================================================================
    for (rider = result; rider != NULL && !stop_scanner; rider = rider->ai_next)
    {
        struct sockaddr_storage src_addr; // Source address
        char ip_str[INET6_ADDRSTRLEN];

        // Obtain IP address of interface
        int iface_rc = get_interface_ip(cfg->interface, rider->ai_family, &src_addr);
        if (iface_rc == EX_OSERR)
        {
            freeaddrinfo(result);
            pcap_close(handle);
            return EX_OSERR;
        }
        if (iface_rc != 0)
        {
            continue; // Interface skipped if it has no address for that protocol
        }

        // Creating sockets
        int tcp_sock = socket(rider->ai_family, SOCK_RAW, IPPROTO_TCP);
        int udp_sock = socket(rider->ai_family, SOCK_RAW, IPPROTO_UDP);

        if (tcp_sock < 0 || udp_sock < 0)
        {
            if (tcp_sock >= 0)
            {
                close(tcp_sock);
            }
            if (udp_sock >= 0)
            {
                close(udp_sock);
            }

            if (errno == EACCES || errno == EPERM)
            {
                fprintf(stderr, "Error: Root privileges required for raw sockets.\n");
                freeaddrinfo(result);
                pcap_close(handle);
                return EX_NOPERM;
            }
            else
            {
                fprintf(stderr, "Error: System failed to create raw sockets (errno: %d).\n", errno);
                freeaddrinfo(result);
                pcap_close(handle);
                return EX_OSERR;
            }
        }

        // IPv4: Building custom header
        if (rider->ai_family == AF_INET)
        {
            int one = 1;
            setsockopt(tcp_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
            setsockopt(udp_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
            inet_ntop(AF_INET, &((struct sockaddr_in *)rider->ai_addr)->sin_addr, ip_str,
                      sizeof(ip_str));
        }
        // IPv6: Header is built by kernel
        else
        {
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)rider->ai_addr)->sin6_addr, ip_str,
                      sizeof(ip_str));
        }

        // PCAP Filter for capturing responses
        char filter_exp[PCAP_FILTER_MAX_LEN];
        if (rider->ai_family == AF_INET)
        {
            snprintf(filter_exp, sizeof(filter_exp), "src host %s and (tcp dst port %u or icmp)",
                     ip_str, tcp_src_port);
        }
        else
        {
            snprintf(filter_exp, sizeof(filter_exp), "src host %s and (tcp dst port %u or icmp6)",
                     ip_str, tcp_src_port);
        }

        struct bpf_program fp;

        // Filter compilation
        if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1)
        {
            fprintf(stderr, "Error: pcap filter compile failed: %s\n", pcap_geterr(handle));
            close(tcp_sock);
            close(udp_sock);
            freeaddrinfo(result);
            pcap_close(handle);
            return EX_SOFTWARE;
        }

        // Filter application
        if (pcap_setfilter(handle, &fp) == -1)
        {
            fprintf(stderr, "Error: pcap filter set failed: %s\n", pcap_geterr(handle));
            pcap_freecode(&fp);
            close(tcp_sock);
            close(udp_sock);
            freeaddrinfo(result);
            pcap_close(handle);
            return EX_SOFTWARE;
        }

        pcap_freecode(&fp);
        // ==========================================================================
        // -------------------------------- TCP SCAN --------------------------------
        // ==========================================================================
        for (size_t i = 0; i < cfg->tcp_cnt && !stop_scanner; i++)
        {
            uint16_t port = cfg->tcp_ports[i];
            int state = STATE_FILTERED;
            int res = 0;

            // Retry mechanism (In the assignment, only one additional attempt should be made)
            for (int retry = 0; retry < TCP_ATTEMPTS && !stop_scanner; retry++)
            {
                // IPv4
                if (rider->ai_family == AF_INET)
                {
                    res = send_tcp_syn_v4(tcp_sock, (struct sockaddr_in *)rider->ai_addr,
                                          (struct sockaddr_in *)&src_addr, cfg->tcp_ports[i],
                                          tcp_src_port);
                }
                // IPv6
                else
                {
                    res = send_tcp_syn_v6(tcp_sock, (struct sockaddr_in6 *)rider->ai_addr,
                                          (struct sockaddr_in6 *)&src_addr, cfg->tcp_ports[i],
                                          tcp_src_port);
                }

                if (res != 0)
                {
                    close(tcp_sock);
                    close(udp_sock);
                    freeaddrinfo(result);
                    pcap_close(handle);
                    return res;
                }

                // Wait for response
                state = wait_for_port_response(handle, port, IPPROTO_TCP, cfg->timeout_ms, datalink,
                                               tcp_src_port);

                // Breaks when OPEN or CLOSED states are obtained, so program dont have to retry
                if (state != STATE_FILTERED)
                {
                    break;
                }
            }
            if (!stop_scanner)
            {
                printf("%s %d tcp %s\n", ip_str, port, states[state]);
            }
        }

        // ==========================================================================
        // -------------------------------- UDP SCAN --------------------------------
        // ==========================================================================
        for (size_t i = 0; i < cfg->udp_cnt && !stop_scanner; i++)
        {
            int port = cfg->udp_ports[i];
            int res = 0;

            if (rider->ai_family == AF_INET)
            {
                res = send_udp_v4(udp_sock, (struct sockaddr_in *)rider->ai_addr,
                                  (struct sockaddr_in *)&src_addr, cfg->udp_ports[i], udp_src_port);
            }
            else
            {
                res =
                    send_udp_v6(udp_sock, (struct sockaddr_in6 *)rider->ai_addr,
                                (struct sockaddr_in6 *)&src_addr, cfg->udp_ports[i], udp_src_port);
            }

            if (res != 0)
            {
                close(tcp_sock);
                close(udp_sock);
                freeaddrinfo(result);
                pcap_close(handle);
                return res;
            }

            int state = wait_for_port_response(handle, port, IPPROTO_UDP, cfg->timeout_ms, datalink,
                                               udp_src_port);

            // UDP can contain only state OPEN or state CLOSED, if no response arrived, functions
            // wait_for_port_response returns FILTERED, but the assignment tells us that is counted
            // as OPEN -> so we convert STATE_FILTERED to STATE_OPEN
            if (state == STATE_FILTERED)
            {
                state = STATE_OPEN;
            }
            if (!stop_scanner)
            {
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
