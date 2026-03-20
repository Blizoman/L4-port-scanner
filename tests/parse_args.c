#include "greatest.h"
#include "../src/parser.h"
#include "../src/config.h"
#include <string.h>

// ============================================================================
// -------------------------- PARSE ARGS TESTS --------------------------------
// ============================================================================

// Pomocné makro na resetovanie getopt stavu pred každým testom
#define RESET_GETOPT() do { optind = 1; opterr = 0; } while(0)

TEST args_valid_full(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "-t", "80,443", "-u", "53", "-w", "2000", "localhost"};
    int argc = 10;

    ASSERT_EQ(EX_OK, parse_args(argc, argv, &cfg));
    ASSERT_STR_EQ("eth0", cfg.interface);
    ASSERT_STR_EQ("localhost", cfg.host);
    
    ASSERT_EQ(2, cfg.tcp_cnt);
    ASSERT_EQ(80, cfg.tcp_ports[0]);
    ASSERT_EQ(443, cfg.tcp_ports[1]);
    
    ASSERT_EQ(1, cfg.udp_cnt);
    ASSERT_EQ(53, cfg.udp_ports[0]);
    
    ASSERT_EQ(2000, cfg.timeout_ms);
    PASS();
}

TEST args_valid_minimal(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "tun0", "192.168.1.1"};
    int argc = 4;

    ASSERT_EQ(EX_OK, parse_args(argc, argv, &cfg));
    ASSERT_STR_EQ("tun0", cfg.interface);
    ASSERT_STR_EQ("192.168.1.1", cfg.host);
    ASSERT_EQ(0, cfg.tcp_cnt);
    ASSERT_EQ(0, cfg.udp_cnt);
    PASS();
}

TEST args_missing_interface(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-t", "80", "localhost"};
    int argc = 4;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

TEST args_missing_host(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "-t", "80"};
    int argc = 5;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

TEST args_too_many_hosts(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "localhost", "extra_host"};
    int argc = 5;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

TEST args_invalid_timeout_string(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "-w", "abc", "localhost"};
    int argc = 6;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

TEST args_invalid_timeout_zero(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "-w", "0", "localhost"};
    int argc = 6;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

TEST args_invalid_timeout_negative(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "-w", "-500", "localhost"};
    int argc = 6;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

TEST args_option_missing_value(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "localhost", "-t"};
    int argc = 5;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

TEST args_option_steals_next_option(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "-t", "-u", "53", "localhost"};
    int argc = 7;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

TEST args_unknown_option(void) {
    struct Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    RESET_GETOPT();

    char *argv[] = {"./ipk-L4-scan", "-i", "eth0", "-x", "localhost"};
    int argc = 5;

    ASSERT_EQ(EX_USAGE, parse_args(argc, argv, &cfg));
    PASS();
}

SUITE(parse_args_suite) {
    RUN_TEST(args_valid_full);
    RUN_TEST(args_valid_minimal);
    RUN_TEST(args_missing_interface);
    RUN_TEST(args_missing_host);
    RUN_TEST(args_too_many_hosts);
    RUN_TEST(args_invalid_timeout_string);
    RUN_TEST(args_invalid_timeout_negative);
    RUN_TEST(args_invalid_timeout_zero);
    RUN_TEST(args_option_missing_value);
    RUN_TEST(args_option_steals_next_option);
    RUN_TEST(args_unknown_option);
}