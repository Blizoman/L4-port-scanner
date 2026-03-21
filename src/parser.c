#include "parser.h"

int parse_args(int argc, char *argv[], struct Config *cfg)
{
    struct option longopts[] = {{"help", no_argument, 0, 'h'}, {0, 0, 0, 0}};

    // Manual print for -h or --help (Helper function)
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)
        {
            print_help();
        }
    }

    // Interfaces print for -i without specified interface naem
    if (argc == 2 && strcmp(argv[1], "-i") == 0)
    {
        pcap_if_t *alldevs;
        char errbuf[PCAP_ERRBUF_SIZE];

        // Gets all interfaces,
        if (pcap_findalldevs(&alldevs, errbuf) == -1)
        {
            fprintf(stderr, "Error: failed to get interfaces: %s\n", errbuf);
            return EX_OSERR;
        }
        // loop trough them,
        for (pcap_if_t *device = alldevs; device != NULL; device = device->next)
        {
            // prints a name of current interface with description (if it has).
            printf("%s", device->name);
            if (device->description)
            {
                printf(" (%s)", device->description);
            }
            printf("\n");
        }
        // Free memory
        pcap_freealldevs(alldevs);
        exit(EX_OK);
    }

    int opt;

    // Parse all arguments from command-line
    while ((opt = getopt_long(argc, argv, ":i:t:u:w:", longopts, NULL)) != -1)
    {
        // If option is waiting for argument but gets another option, the input was invalid
        // (Without concerning -h)
        if (optarg && optarg[0] == '-' && opt != 'h')
        {
            fprintf(stderr, "Error: Option -%c requires a value, but found '%s'\n", opt, optarg);
            return EX_USAGE;
        }

        switch (opt)
        {
        case 'i':
        {
            // Saves the interface name in our config structure.
            cfg->interface = optarg;
            break;
        }
        case 't':
        {
            // Handle all TCP ports and save them into a tcp buffer.
            if (parse_ports(optarg, cfg->tcp_ports, &(cfg->tcp_cnt)) != 0)
            {
                fprintf(stderr, "Error: invalid TCP port(s) specified in '%s'\n", optarg);
                return EX_USAGE;
            }
            break;
        }
        case 'u':
        {
            // Handle all UDP ports and save them into a tcp buffer.
            if (parse_ports(optarg, cfg->udp_ports, &(cfg->udp_cnt)) != 0)
            {
                fprintf(stderr, "Error: invalid UDP port(s) specified in '%s'\n", optarg);
                return EX_USAGE;
            }
            break;
        }
        case 'w':
        {
            // Transaltion of string to number (long) using "strtol", then
            // checks, if the number is correct.
            char *endptr;
            long newborn = strtol(optarg, &endptr, STRTOL_BASE);
            if (*endptr != '\0' || newborn <= 0)
            {
                fprintf(stderr, "Error: -w requires a positive numeric value\n");
                return EX_USAGE;
            }
            cfg->timeout_ms = newborn;
            break;
        }
        case ':':
        {
            // Option was waiting for an argument but did not receive.
            fprintf(stderr, "Error: Option -%c requires an argument\n", optopt);
            return EX_USAGE;
        }
        case '?':
        {
            // Unknown option
            fprintf(stderr, "Error: Unknown option -%c\n", optopt);
            return EX_USAGE;
        }
        }
    }

    // Check if HOST was entered
    if (optind >= argc)
    {
        fprintf(stderr, "Error: missing HOST\n");
        return EX_USAGE;
    }

    // Check if INTERFACE was entered
    if (cfg->interface == NULL)
    {
        fprintf(stderr, "Error: -i INTERFACE is required\n");
        return EX_USAGE;
    }

    // Check if there is only one HOST
    if (optind + 1 < argc)
    {
        fprintf(stderr, "Error: too many arguments (expected only one HOST)\n");
        return EX_USAGE;
    }

    // Save HOST
    cfg->host = argv[optind];
    return EX_OK;
}
// ==========================================================================

// ==========================================================================

int parse_ports(const char *arg, uint16_t *ports_array, size_t *count_ptr)
{
    char *endptr;

    // Option 1: More ports, not in a row.
    if (strchr(arg, ','))
    {
        // Creates a copy before using "strtok".
        char *copy = strdup(arg);
        if (!copy)
            return EX_OSERR;

        // Separetes the string using COMMA
        char *comma = strtok(copy, ",");
        while (comma != NULL)
        {
            if (*count_ptr >= MAX_PORT_COUNT)
            {
                free(copy);
                return EX_USAGE;
            }

            // Translate string to number and checks Its validity.
            long port = strtol(comma, &endptr, STRTOL_BASE);
            if (*endptr != '\0' || port < MIN_PORT || port > MAX_PORT)
            {
                free(copy);
                return EX_USAGE;
            }

            // Save the port and move to antoher one.
            ports_array[(*count_ptr)++] = (int)port;
            comma = strtok(NULL, ",");
        }
        free(copy);
    }
    // Option 2: More ports, in a row.
    else if (strchr(arg, '-'))
    {
        char *copy = strdup(arg);
        if (!copy)
        {
            return EX_OSERR;
        }

        // Separates using dash.
        char *dash = strchr(copy, '-');
        *dash = '\0';

        char *start_str = copy;
        char *end_str = dash + 1;

        // Translates and check if numeration from
        // start to end is growing
        long start = strtol(start_str, &endptr, STRTOL_BASE);
        if (*endptr != '\0')
        {
            free(copy);
            return EX_USAGE;
        }

        long end = strtol(end_str, &endptr, STRTOL_BASE);
        if (*endptr != '\0')
        {
            free(copy);
            return EX_USAGE;
        }

        // CHeck the range of PORTS
        if ((start < MIN_PORT || start > MAX_PORT) || (end < MIN_PORT || end > MAX_PORT))
        {
            free(copy);
            return EX_USAGE;
        }

        if (start > end)
        {
            free(copy);
            return EX_USAGE;
        }

        // Filling an array with all available ports.
        for (long i = start; i <= end; i++)
        {
            if (*count_ptr >= MAX_PORT_COUNT)
            {
                free(copy);
                return EX_USAGE;
            }
            ports_array[(*count_ptr)++] = (int)i;
        }
        free(copy);
    }
    // Option 3: Single port.
    else
    {
        if (*count_ptr >= MAX_PORT_COUNT)
            return EX_USAGE;

        // Translates string to number, checks the ranges and write
        // it in the buffer.
        long port = strtol(arg, &endptr, STRTOL_BASE);
        if (*endptr != '\0' || port < MIN_PORT || port > MAX_PORT)
            return EX_USAGE;

        ports_array[(*count_ptr)++] = (uint16_t)port;
    }
    return EX_OK;
}
// ==========================================================================

// ==========================================================================

void print_help()
{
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
    exit(0);
}