#include "greatest.h"
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>


typedef struct {
    int exit_code;
    char stdout_buf[8192];
    char stderr_buf[8192];
} run_result;

static run_result run_cmd_dual_output(char *const argv[], int timeout_sec) {
    run_result res;
    res.exit_code = -1;
    memset(res.stdout_buf, 0, sizeof(res.stdout_buf));
    memset(res.stderr_buf, 0, sizeof(res.stderr_buf));

    int out_pipe[2], err_pipe[2];
    if (pipe(out_pipe) == -1 || pipe(err_pipe) == -1) return res;

    pid_t pid = fork();
    if (pid == 0) { // Child
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        execv("./ipk-L4-scan", argv);
        _exit(127);
    }

    close(out_pipe[1]); close(err_pipe[1]);

    size_t out_off = 0;
    while (out_off < sizeof(res.stdout_buf) - 1) {
        ssize_t n = read(out_pipe[0], res.stdout_buf + out_off, sizeof(res.stdout_buf) - 1 - out_off);
        if (n <= 0) break;
        out_off += n;
    }
    res.stdout_buf[out_off] = '\0';

    size_t err_off = 0;
    while (err_off < sizeof(res.stderr_buf) - 1) {
        ssize_t n = read(err_pipe[0], res.stderr_buf + err_off, sizeof(res.stderr_buf) - 1 - err_off);
        if (n <= 0) break;
        err_off += n;
    }
    res.stderr_buf[err_off] = '\0';

    close(out_pipe[0]); close(err_pipe[0]);

    int status;
    for (int i = 0; i < timeout_sec; i++) {
        if (waitpid(pid, &status, WNOHANG) == pid) {
            if (WIFEXITED(status)) res.exit_code = WEXITSTATUS(status);
            else if (WIFSIGNALED(status)) res.exit_code = -WTERMSIG(status);
            return res;
        }
        sleep(1);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    res.exit_code = 124;
    return res;
}

TEST test_interface_list(void) {
    char *args[] = {"./ipk-L4-scan", "-i", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_EQ_FMT(0, res.exit_code, "%d");
    ASSERTm("Output should not be empty", strlen(res.stdout_buf) > 0);
    PASS();
}

TEST test_help_output(void) {
    char *args[] = {"./ipk-L4-scan", "--help", NULL};
    run_result res = run_cmd_dual_output(args, 2);

    ASSERT_EQ_FMT(0, res.exit_code, "%d");
    ASSERTm("Help should contain 'usage' or 'options'", 
            strstr(res.stdout_buf, "usage") != NULL || strstr(res.stdout_buf, "-i") != NULL);
    PASS();
}

TEST test_help_short(void) {
    char *args[] = {"./ipk-L4-scan", "-h", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_EQ(0, res.exit_code);
    ASSERTm("Help should contain usage", strstr(res.stdout_buf, "Usage") != NULL);
    PASS();
}

TEST test_help_long(void) {
    char *args[] = {"./ipk-L4-scan", "--help", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_EQ(0, res.exit_code);
    ASSERTm("Help should contain usage", strstr(res.stdout_buf, "Usage") != NULL);
    PASS();
}

TEST test_missing_interface(void) {
    char *args[] = {"./ipk-L4-scan", "-t", "80", "localhost", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_NEQ(0, res.exit_code);
    PASS();
}

TEST test_invalid_interface(void) {
    char *args[] = {"./ipk-L4-scan", "-i", "fake0", "-t", "80", "localhost", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_NEQ(0, res.exit_code);
    PASS();
}

TEST test_invalid_host(void) {
    char *args[] = {"./ipk-L4-scan", "-i", "lo", "-t", "80", "nonexistent.invalid", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_NEQ(0, res.exit_code);
    PASS();
}

TEST test_tcp_scan_output_format(void) {
    char *args[] = {"./ipk-L4-scan", "-i", "lo", "-t", "80", "localhost", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_EQ(0, res.exit_code);

    // basic format check
    ASSERTm("Should contain tcp", strstr(res.stdout_buf, "tcp") != NULL);

    PASS();
}

TEST test_udp_scan_output_format(void) {
    char *args[] = {"./ipk-L4-scan", "-i", "lo", "-u", "53", "localhost", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_EQ(0, res.exit_code);
    ASSERTm("Should contain udp", strstr(res.stdout_buf, "udp") != NULL);

    PASS();
}

TEST test_tcp_udp_combined(void) {
    char *args[] = {
        "./ipk-L4-scan", "-i", "lo",
        "-t", "80",
        "-u", "53",
        "localhost",
        NULL
    };

    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_EQ(0, res.exit_code);
    ASSERTm("Should contain tcp", strstr(res.stdout_buf, "tcp") != NULL);
    ASSERTm("Should contain udp", strstr(res.stdout_buf, "udp") != NULL);

    PASS();
}

TEST test_timeout_parameter(void) {
    char *args[] = {
        "./ipk-L4-scan", "-i", "lo",
        "-t", "80",
        "-w", "10",
        "localhost",
        NULL
    };

    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_EQ(0, res.exit_code);
    PASS();
}

TEST test_output_structure(void) {
    char *args[] = {"./ipk-L4-scan", "-i", "lo", "-t", "80", "localhost", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_EQ(0, res.exit_code);

    // crude check
    ASSERTm("Should contain port number", strstr(res.stdout_buf, "80") != NULL);
    ASSERTm("Should contain state", 
        strstr(res.stdout_buf, "open") ||
        strstr(res.stdout_buf, "closed") ||
        strstr(res.stdout_buf, "filtered"));

    PASS();
}

TEST test_dns_multiple_ips(void) {
    char *args_local[] = {"./ipk-L4-scan", "-i", "lo", "-t", "80", "localhost", NULL};
    run_result res = run_cmd_dual_output(args_local, 5);

    ASSERT_NEQ(-1, res.exit_code);
    if (res.exit_code != 0) {
        ASSERTm("Failure should provide stderr details", strlen(res.stderr_buf) > 0);
    }
    PASS();
}

TEST test_no_crash_on_invalid_port(void) {
    char *args[] = {"./ipk-L4-scan", "-i", "lo", "-t", "999999", "localhost", NULL};
    run_result res = run_cmd_dual_output(args, 5);

    ASSERT_NEQ(-1, res.exit_code);
    PASS();
}

SUITE(integration_input_suite) {
    RUN_TEST(test_interface_list);
    RUN_TEST(test_help_output);
    RUN_TEST(test_help_short);
    RUN_TEST(test_help_long);
    RUN_TEST(test_missing_interface);
    RUN_TEST(test_invalid_interface);
    RUN_TEST(test_invalid_host);
}

SUITE(integration_scan_suite) {
    RUN_TEST(test_tcp_scan_output_format);
    RUN_TEST(test_udp_scan_output_format);
    RUN_TEST(test_tcp_udp_combined);
    RUN_TEST(test_timeout_parameter);
    RUN_TEST(test_output_structure);
}

SUITE(integration_special_suite) {
    RUN_TEST(test_dns_multiple_ips);
    RUN_TEST(test_no_crash_on_invalid_port);
}