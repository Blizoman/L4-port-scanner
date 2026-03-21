#include "greatest.h"
#include "../src/net_utils.h"
#include <string.h>
#include <arpa/inet.h>

// ============================================================================
// ----------------------- CALCULATE CHECKSUM TESTS ---------------------------
// ============================================================================

TEST test_checksum_zero(void) {
    uint8_t data[] = {0x00, 0x00, 0x00, 0x00};

    // Sum of 0es is 0, ones complement from 0x0000 is 0xFFFF 
    uint16_t check = calculate_checksum((uint16_t *)data, 4);
    ASSERT_EQ(0xFFFF, check);
    PASS();
}

TEST test_checksum_basic(void) {
    uint8_t data[] = {0x00, 0x01, 0xF2, 0x03};

    // Big endian: 0x0001 + 0xF203 = 0xF204 → ~ = 0x0DFB
    uint16_t check = calculate_checksum((uint16_t *)data, 4);
    
    ASSERT_EQ(0x0DFB, check); 
    PASS();
}

TEST test_checksum_odd_length(void) {
    // ODD number of bytes is expanded by zero
    uint8_t data[] = {0x45, 0x00, 0x00}; 
    uint16_t check = calculate_checksum((uint16_t *)data, 3);
    
    ASSERT_NEQ(0, check);
    PASS();
}

TEST test_checksum_real_ipv4_header(void) {
    uint8_t ip_header[] = {
        0x45, 0x00, 0x00, 0x3c,  
        0x1c, 0x46, 0x40, 0x00,  
        0x40, 0x06, 0x00, 0x00,  
        0xac, 0x10, 0x0a, 0x3f,  
        0xac, 0x10, 0x0a, 0x0c   
    };
    
    uint16_t check = calculate_checksum((uint16_t *)ip_header, 20);
    
    // Known checksum by Network byte order is "0xb20a"
    ASSERT_EQ_FMT(0xb20a, check, "0x%04x"); 
    PASS();
}

TEST test_checksum_overflow(void) {
    uint8_t data[] = {0xFF, 0xFF, 0x00, 0x01}; 
    // 0xFFFF + 0x0001 = 0x10000 → fold → 0x0001 → ~ = 0xFFFE

    uint16_t check = calculate_checksum(data, 4);
    ASSERT_EQ(0xFFFE, check);
    PASS();
}

TEST test_checksum_multiple_carry(void) {
    uint8_t data[] = {
        0xFF, 0xFF,
        0xFF, 0xFF,
        0xFF, 0xFF
    };

    uint16_t check = calculate_checksum(data, 6);

    ASSERT_EQ(0x0000, check);
    PASS();
}

TEST test_checksum_all_ones(void) {
    uint8_t data[] = {0xFF, 0xFF};

    uint16_t check = calculate_checksum(data, 2);

    // 0xFFFF → ~ = 0x0000
    ASSERT_EQ(0x0000, check);
    PASS();
}

TEST test_checksum_single_byte(void) {
    uint8_t data[] = {0xAB};

    uint16_t check = calculate_checksum(data, 1);

    // 0xAB00 → ~ = 0x54FF
    ASSERT_EQ(0x54FF, check);
    PASS();
}

TEST test_checksum_empty(void) {
    uint16_t check = calculate_checksum(NULL, 0);

    ASSERT_EQ(0xFFFF, check);
    PASS();
}

TEST test_checksum_validation_property(void) {
    uint8_t data[] = {0x12, 0x34, 0x56, 0x78};

    uint16_t check = calculate_checksum(data, 4);

    uint8_t extended[6];
    memcpy(extended, data, 4);
    extended[4] = check >> 8;
    extended[5] = check & 0xFF;

    uint16_t result = calculate_checksum(extended, 6);

    ASSERT_EQ(0x0000, result);
    PASS();
}

SUITE(net_checksum_suite) {
    RUN_TEST(test_checksum_zero);
    RUN_TEST(test_checksum_basic);
    RUN_TEST(test_checksum_odd_length);
    RUN_TEST(test_checksum_real_ipv4_header);
    RUN_TEST(test_checksum_overflow);
    RUN_TEST(test_checksum_multiple_carry);
    RUN_TEST(test_checksum_all_ones);
    RUN_TEST(test_checksum_single_byte);
    RUN_TEST(test_checksum_empty);
    RUN_TEST(test_checksum_validation_property);
}