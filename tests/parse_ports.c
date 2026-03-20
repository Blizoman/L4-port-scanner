#include "greatest.h"
#include "../src/parser.h"
#include "../src/config.h"
#include <string.h>

// ============================================================================
// -------------------------- PARSE PORTS TESTS -------------------------------
// ============================================================================

TEST single_port_valid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("80", ports, &count));
    ASSERT_EQ(1, count);
    ASSERT_EQ(80, ports[0]);
    PASS();
}

TEST single_port_min(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("1", ports, &count));
    ASSERT_EQ(1, count);
    ASSERT_EQ(1, ports[0]);
    PASS();
}

TEST single_port_max(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("65535", ports, &count));
    ASSERT_EQ(1, count);
    ASSERT_EQ(65535, ports[0]);
    PASS();
}

TEST single_port_zero_invalid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("0", ports, &count));
    PASS();
}

TEST single_port_over_max_invalid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("65536", ports, &count));
    PASS();
}

TEST single_port_negative_invalid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("-1", ports, &count));
    PASS();
}

TEST single_port_non_numeric_invalid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("abc", ports, &count));
    PASS();
}

TEST single_port_mixed_invalid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("80abc", ports, &count));
    PASS();
}

TEST comma_two_ports(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("22,80", ports, &count));
    ASSERT_EQ(2, count);
    ASSERT_EQ(22, ports[0]);
    ASSERT_EQ(80, ports[1]);
    PASS();
}

TEST comma_multiple_ports(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("21,22,80,443,8080", ports, &count));
    ASSERT_EQ(5, count);
    ASSERT_EQ(21, ports[0]);
    ASSERT_EQ(22, ports[1]);
    ASSERT_EQ(80, ports[2]);
    ASSERT_EQ(443, ports[3]);
    ASSERT_EQ(8080, ports[4]);
    PASS();
}

TEST comma_invalid_port_in_list(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("22,0,80", ports, &count));
    PASS();
}

TEST comma_non_numeric_in_list(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("22,abc,80", ports, &count));
    PASS();
}

TEST comma_empty_element(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;

    ASSERT_EQ(EX_OK, parse_ports("22,,80", ports, &count));
    ASSERT_EQ(2, count);
    PASS();
}

TEST range_valid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("20-25", ports, &count));
    ASSERT_EQ(6, count);
    ASSERT_EQ(20, ports[0]);
    ASSERT_EQ(21, ports[1]);
    ASSERT_EQ(22, ports[2]);
    ASSERT_EQ(23, ports[3]);
    ASSERT_EQ(24, ports[4]);
    ASSERT_EQ(25, ports[5]);
    PASS();
}

TEST range_single_port(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("80-80", ports, &count));
    ASSERT_EQ(1, count);
    ASSERT_EQ(80, ports[0]);
    PASS();
}

TEST range_full(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("1-65535", ports, &count));
    ASSERT_EQ(65535, count);
    ASSERT_EQ(1, ports[0]);
    ASSERT_EQ(65535, ports[65534]);
    PASS();
}

TEST range_reversed_invalid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("80-20", ports, &count));
    PASS();
}

TEST range_start_zero_invalid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("0-80", ports, &count));
    PASS();
}

TEST range_end_over_max_invalid(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("1-65536", ports, &count));
    PASS();
}

TEST range_non_numeric_start(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("abc-80", ports, &count));
    PASS();
}

TEST range_non_numeric_end(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_USAGE, parse_ports("20-abc", ports, &count));
    PASS();
}

TEST count_accumulates(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = 0;
    
    ASSERT_EQ(EX_OK, parse_ports("22", ports, &count));
    ASSERT_EQ(EX_OK, parse_ports("80", ports, &count));
    ASSERT_EQ(2, count);
    ASSERT_EQ(22, ports[0]);
    ASSERT_EQ(80, ports[1]);
    PASS();
}

TEST max_port_count_exceeded(void) {
    uint16_t ports[MAX_PORT_COUNT];
    size_t count = MAX_PORT_COUNT;  
    
    ASSERT_EQ(EX_USAGE, parse_ports("80", ports, &count));
    PASS();
}

SUITE(single_port_suite) {
    RUN_TEST(single_port_valid);
    RUN_TEST(single_port_min);
    RUN_TEST(single_port_max);
    RUN_TEST(single_port_zero_invalid);
    RUN_TEST(single_port_over_max_invalid);
    RUN_TEST(single_port_negative_invalid);
    RUN_TEST(single_port_non_numeric_invalid);
    RUN_TEST(single_port_mixed_invalid);
}
SUITE(comma_suite) {
    RUN_TEST(comma_two_ports);
    RUN_TEST(comma_multiple_ports);
    RUN_TEST(comma_invalid_port_in_list);
    RUN_TEST(comma_non_numeric_in_list);
    RUN_TEST(comma_empty_element);
}
SUITE(range_suite) {
    RUN_TEST(range_valid);
    RUN_TEST(range_single_port);
    RUN_TEST(range_full);
    RUN_TEST(range_reversed_invalid);
    RUN_TEST(range_start_zero_invalid);
    RUN_TEST(range_end_over_max_invalid);
    RUN_TEST(range_non_numeric_start);
    RUN_TEST(range_non_numeric_end);
}
SUITE(edge_cases_suite) {
    RUN_TEST(count_accumulates);
    RUN_TEST(max_port_count_exceeded);
}



