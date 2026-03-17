#include "parser.h"


int parse_args(int argc, char *argv[], struct Config *cfg){
    struct option longopts[] = {
        {"help", no_argument, 0, 'h'},
        {0,0,0,0}
    };

    // Check for -h and --help first (exact match only)
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_help();
        }
    }

    if (argc == 2 && strcmp(argv[1], "-i") == 0){
        pcap_if_t *alldevs;
        char errbuf[PCAP_ERRBUF_SIZE];
        if(pcap_findalldevs(&alldevs, errbuf) == -1){
            fprintf(stderr, "Error: failed to get interfaces: %s\n", errbuf);
            return EX_OSERR;
        }
        for(pcap_if_t *device = alldevs; device != NULL; device  = device ->next){
            printf("%s", device->name);
            if(device->description){
                printf(" (%s)", device->description);
            }
            printf("\n");
        }

        pcap_freealldevs(alldevs);
        exit(EX_OK);
    }

    int opt;
    while ((opt = getopt_long(argc, argv, ":i:t:u:w:", longopts, NULL)) != -1){

        if (optarg && optarg[0] == '-' && opt != 'h') {
            fprintf(stderr, "Error: Option -%c requires a value, but found '%s'\n", opt, optarg);
            return EX_USAGE;
        }

        switch(opt){
            case 'i': {
                cfg->interface = optarg;
                break;
            }
            case 't': {
                if (parse_ports(optarg, cfg->tcp_ports, &(cfg->tcp_cnt)) != 0) {
                    fprintf(stderr, "Error: invalid TCP port(s) specified in '%s'\n", optarg);
                    return EX_USAGE; 
                }
                break;
            }
            case 'u':{
                if (parse_ports(optarg, cfg->udp_ports, &(cfg->udp_cnt)) != 0) {
                    fprintf(stderr, "Error: invalid UDP port(s) specified in '%s'\n", optarg);
                    return EX_USAGE;
                }
                break;
            }
            case 'w': {
                char *endptr;
                int t = strtol(optarg, &endptr, 10);
                if (*endptr != '\0' || t <= 0) {
                    fprintf(stderr, "Error: -w requires a positive numeric value\n");
                    return EX_USAGE;
                }
                cfg->timeout_ms = t;
                break;
            }
            case ':': {
                fprintf(stderr, "Error: Option -%c requires an argument\n", optopt);
                return EX_USAGE;
            }
            case '?': {
                fprintf(stderr, "Error: Unknown option -%c\n", optopt);
                return EX_USAGE;
            }
        }
    }
    if (optind >= argc) {
        fprintf(stderr, "Error: missing HOST\n");
        return EX_USAGE;
    }

    if (cfg->interface == NULL) {
        fprintf(stderr, "Error: -i INTERFACE is required\n");
        return EX_USAGE;
    }

    if (optind + 1 < argc) {
        fprintf(stderr, "Error: too many arguments (expected only one HOST)\n");
        return EX_USAGE;
    }

    cfg->host = argv[optind];
    return EX_OK;
}

int parse_ports(const char *arg, int *ports_array, int *count_ptr) {
    if (strchr(arg, ',')) {
        char *copy = strdup(arg);
        char *separate = strtok(copy, ",");
        while (separate != NULL) {
            int port = atoi(separate);
            if (port < 1 || port > 65535) { 
                free(copy); 
                return EX_USAGE; 
            }
            ports_array[(*count_ptr)++] = port;
            separate = strtok(NULL, ",");
        }
        free(copy);
    } 
    else if (strchr(arg, '-')) {
        char *copy = strdup(arg);
        char *dash = strchr(copy, '-');
        *dash = '\0';
        int start = atoi(copy);
        int end = atoi(dash + 1);

        if ((start < 1 || start > 65535) || (end < 1 || end > 65535)) { 
            free(copy); 
            return EX_USAGE; 
        }

        if (start > end) { 
            free(copy); 
            return EX_USAGE; 
        }

        for (int i = start; i <= end; i++) {
            ports_array[(*count_ptr)++] = i;
        }
        free(copy);
    } 
    else {
        int port = atoi(arg);
        if (port < 1 || port > 65535) return EX_USAGE;
        ports_array[(*count_ptr)++] = atoi(arg);
    }
    return EX_OK;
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