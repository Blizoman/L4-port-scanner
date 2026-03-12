#include "parser.h"


int parse_args(int argc, char *argv[], struct Config *cfg){
    struct option longopts[] = {
        {"help", no_argument, 0, 'h'},
        {0,0,0,0}
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_help(); 
        }
    }


    if (argc == 2 && strcmp(argv[1], "-i") == 0){
        pcap_if_t *alldevs;
        char errbuf[PCAP_ERRBUF_SIZE];
        if(pcap_findalldevs(&alldevs, errbuf) == -1){
            return -1;
        }
        for(pcap_if_t *device = alldevs; device != NULL; device  = device ->next){
            printf("%s", device->name);
            if(device->description){
                printf(" (%s)", device->description);
            }
            printf("\n");
        }

        pcap_freealldevs(alldevs);
        return 0;
    }

    int opt;
    while ((opt = getopt_long(argc, argv, "hi:t:u:w:", longopts, NULL)) != -1){
        switch(opt){
            case 'i': {
                // jeden interface
                cfg->interface = optarg;
                break;
            }
            case 't': {
                parse_ports(optarg, cfg->tcp_ports, &(cfg->tcp_cnt));
                break;
            }
            case 'u':{
                parse_ports(optarg, cfg->udp_ports, &(cfg->udp_cnt));
                break;
            }
            case 'w': {
                char *endptr;
                int t = strtol(optarg, &endptr, 10);
                if (*endptr == '\0' && t > 0) {
                    cfg->timeout_ms = t;
                }
                break;
            }
        }
    }
    if (optind < argc && cfg->interface != NULL) {
        cfg->host = argv[optind];
    }
    else{
        return -1; //missing host
    }
    return 0;
}

void parse_ports(const char *arg, int *ports_array, int *count_ptr) {
    if (strchr(arg, ',')) {
        char *copy = strdup(arg);
        char *separate = strtok(copy, ",");
        while (separate != NULL) {
            ports_array[(*count_ptr)++] = atoi(separate);
            separate = strtok(NULL, ",");
        }
        free(copy);
    } else if (strchr(arg, '-')) {
        char *copy = strdup(arg);
        char *dash = strchr(copy, '-');
        *dash = '\0';
        int start = atoi(copy);
        int end = atoi(dash + 1);
        for (int i = start; i <= end; i++) {
            ports_array[(*count_ptr)++] = i;
        }
        free(copy);
    } else {
        ports_array[(*count_ptr)++] = atoi(arg);
    }
}

void print_help() {
    printf("Usage:\n");
    printf("./ipk-L4-scan -i INTERFACE [-u PORTS] [-t PORTS] HOST [-w TIMEOUT] [-h | --help]\n");
    printf("./ipk-L4-scan -i\n");
    printf("./ipk-L4-scan -h\n");
    printf("./ipk-L4-scan --help\n\n");

    printf("Options:\n");
    printf("  -h, --help        Show this help message and exit.\n");
    printf("  -i INTERFACE      Network interface to scan through.\n");
    printf("                    If used without value and other parameters,\n");
    printf("                    prints list of active interfaces.\n");
    printf("  -t PORTS          TCP ports to scan (e.g. 22 or 22,23,24 or 6-5735).\n");
    printf("  -u PORTS          UDP ports to scan (e.g. 53 or 97,98,99 or 1-65535).\n");
    printf("  -w TIMEOUT        Timeout in milliseconds (default: 1000).\n\n");

    printf("HOST:\n");
    printf("  Hostname or IPv4/IPv6 address of the scanned device.\n\n");

    printf("Examples:\n");
    printf("  ./ipk-L4-scan -i eth0 -u 53,67 2001:67c:1220:809::93e5:917\n");
    printf("  ./ipk-L4-scan -i eth0 -w 1000 -t 80,443,8080 www.vutbr.cz\n");
    exit(0);    // kvoli mainu bo pustalo potom dalej run_scanner
}