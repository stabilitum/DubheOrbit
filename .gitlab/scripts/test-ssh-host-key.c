/* 仅 CI 使用：调用生产 SSH 会话创建路径，在用户认证之前检查主机公钥结果。 */
#include "common-ssh/key.h"
#include "common-ssh/ssh.h"
#include "common-ssh/user.h"
#include <guacamole/client.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int matched = 0;
static int rejected = 0;
static int unavailable = 0;

static void capture_log(guac_client* client, guac_client_log_level level,
        const char* format, va_list args) {
    (void) client;
    (void) level;
    (void) args;
    if (strstr(format, "Host key match found"))
        matched = 1;
    if (strstr(format, "Host key does not match"))
        rejected = 1;
    if (strstr(format, "Registered SSH host key algorithm")) {
        rejected = 1;
        unavailable = 1;
    }
}

int main(int argc, char** argv) {
    if (argc != 4)
        return 2;
    const char* invalid[] = {NULL, "", "host", "host ssh-dss AAAA",
        "host ssh-ed25519", "host ssh-ed25519 AAAA\nother ssh-rsa AAAA"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        if (guac_common_ssh_host_key_algorithms(invalid[i]))
            return 3;
    }
    const char* rsa = guac_common_ssh_host_key_algorithms("host ssh-rsa AAAA");
    if (!rsa || strcmp(rsa, "rsa-sha2-512,rsa-sha2-256"))
        return 4;
    guac_client* client = guac_client_alloc();
    if (!client)
        return 5;
    client->log_handler = capture_log;
    guac_common_ssh_user* user = guac_common_ssh_create_user(NULL);
    if (!user || guac_common_ssh_init(client))
        return 6;
    int expect_match = !strcmp(argv[3], "match");
    int expect_unavailable = 0;
    if (!strcmp(argv[3], "rsa-sha2")) {
        LIBSSH2_SESSION* probe = libssh2_session_init();
        if (!probe)
            return 7;
        expect_unavailable = libssh2_session_method_pref(probe,
                LIBSSH2_METHOD_HOSTKEY, rsa) != 0;
        expect_match = !expect_unavailable;
        libssh2_session_free(probe);
    }
    /* 空用户名保证不发出用户认证请求；真实握手与公钥校验仍完整执行。 */
    guac_common_ssh_session* session = guac_common_ssh_create_session(client,
            "127.0.0.1", argv[1], user, 3, 0, argv[2], NULL);
    if (session)
        guac_common_ssh_destroy_session(session);
    guac_common_ssh_destroy_user(user);
    guac_client_free(client);
    guac_common_ssh_uninit();
    if ((expect_match ? (!matched || rejected) : (matched || !rejected))
            || (expect_unavailable && !unavailable)) {
        fprintf(stderr, "主机公钥检查不符：matched=%d rejected=%d\n", matched, rejected);
        return 1;
    }
    if (expect_unavailable)
        puts("当前 libssh2 不支持 RSA SHA-2，已验证安全拒绝且未回退 SHA-1");
    return 0;
}
