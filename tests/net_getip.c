#include "greatest.h"
#include "../src/net_utils.h"
#include <string.h>
#include <arpa/inet.h>

// ============================================================================
// ----------------------- GET INTERFACE IP TESTS -----------------------------
// ============================================================================

TEST test_get_interface_ip_lo_ipv4(void) {
    struct sockaddr_storage src_addr;
    memset(&src_addr, 0, sizeof(src_addr));

    // Loopback for local host
    int res = get_interface_ip("lo", AF_INET, &src_addr);
    
    ASSERT_EQ(0, res);
    
    // 127.0.0.1 should be found
    struct sockaddr_in *sin = (struct sockaddr_in *)&src_addr;
    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(sin->sin_addr), ip_str, INET_ADDRSTRLEN);
    
    ASSERT_STR_EQ("127.0.0.1", ip_str);
    PASS();
}

TEST test_get_interface_ip_lo_ipv6(void) {
    struct sockaddr_storage src_addr;
    memset(&src_addr, 0, sizeof(src_addr));

    int res = get_interface_ip("lo", AF_INET6, &src_addr);
    
    ASSERT_EQ(0, res);

    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&src_addr;
    char ip_str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &(sin6->sin6_addr), ip_str, INET6_ADDRSTRLEN);

    ASSERT_STR_EQ("::1", ip_str);
    PASS();
}

TEST test_get_interface_ip_invalid(void) {
    struct sockaddr_storage src_addr;
    memset(&src_addr, 0, sizeof(src_addr));

    // Non-existing interface
    int res = get_interface_ip("chichichicha", AF_INET, &src_addr);
    
    ASSERT_NEQ(0, res);
    PASS();
}

TEST test_get_interface_ip_wrong_family(void) {
    struct sockaddr_storage src_addr;
    memset(&src_addr, 0, sizeof(src_addr));

    int res = get_interface_ip("lo", AF_PACKET, &src_addr);

    ASSERT_NEQ(0, res);
    PASS();
}

TEST test_get_interface_ip_null_result(void) {
    int res = get_interface_ip("lo", AF_INET, NULL);

    ASSERT_NEQ(0, res);
    PASS();
}

TEST test_get_interface_ip_empty_name(void) {
    struct sockaddr_storage src_addr;
    memset(&src_addr, 0, sizeof(src_addr));

    int res = get_interface_ip("", AF_INET, &src_addr);

    ASSERT_NEQ(0, res);
    PASS();
}

TEST test_get_interface_ip_overwrite(void) {
    struct sockaddr_storage src_addr;
    memset(&src_addr, 0xAA, sizeof(src_addr)); // garbage

    int res = get_interface_ip("lo", AF_INET, &src_addr);

    ASSERT_EQ(0, res);

    struct sockaddr_in *sin = (struct sockaddr_in *)&src_addr;
    ASSERT_NEQ(0, sin->sin_addr.s_addr);

    PASS();
}

SUITE(net_getip_suite) {
    
    RUN_TEST(test_get_interface_ip_lo_ipv4);
    RUN_TEST(test_get_interface_ip_lo_ipv6);
    RUN_TEST(test_get_interface_ip_invalid);
    RUN_TEST(test_get_interface_ip_wrong_family);
    RUN_TEST(test_get_interface_ip_null_result);
    RUN_TEST(test_get_interface_ip_empty_name);
    RUN_TEST(test_get_interface_ip_overwrite);
}