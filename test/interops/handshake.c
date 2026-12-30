#include "qlite.h"
#include <netdb.h>

int main(int argc, char** argv){
    const char *host = argc > 1 ? argv[1] : "quic.aiortc.org";
    const char *port = argc > 2 ? argv[2] : "443";

    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM};
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0) return 1;
    char ip[INET_ADDRSTRLEN];
    struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
    inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
    uint16_t port_num = ntohs(sa->sin_port);
    freeaddrinfo(res);
    
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 1;
    static const unsigned char alpn[] = {2, 'h', '3'};
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256");
    SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_load_verify_locations(ctx, NULL, "/etc/ssl/certs");
    
    ql_config_t cfg = {0};
    cfg.local_params.max_idle_timeout_ms = 10000;
    cfg.local_params.max_udp_payload_size = 1472;
    cfg.local_params.initial_max_data = 65536;
    cfg.local_params.initial_max_stream_data_bidi_local = 16384;
    cfg.local_params.initial_max_stream_data_uni = 16384;
    cfg.local_params.initial_max_streams_uni = 3;
    
    static ql_conn_t conn;
    if (ql_conn_init(&conn, QL_ROLE_CLIENT, &cfg) != QLITE_OK) return 1;
    if (qlite_connect(&conn, ip, port_num, ctx) != QLITE_OK) return 1;
    
    SSL *ssl = ((ql_tls_backend_t *)conn.tls.tls_ctx)->ssl;
    SSL_set_tlsext_host_name(ssl, host);
    SSL_set1_host(ssl, host);
    
    uint64_t start = ql_now_ms();
    int rc = QLITE_OK;
    while (ql_now_ms() - start < 10000) {
        rc = ql_conn_tick(&conn, ql_now_ms());
        if (rc < 0 || conn.state >= QL_CONN_CONNECTED) break;
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    
    bool ok = conn.state == QL_CONN_CONNECTED && conn.remote_tp_rcvd;
    printf("%s:%s %s rc=%d state=%d peer_tp=%d close_error=%llu rx=%llu tx=%llu\n",
        host, port, ok ? "PASS" : "FAIL", rc, (int)conn.state,
        (int)conn.remote_tp_rcvd, (unsigned long long)conn.close_error,
        (unsigned long long)conn.pkts_received, (unsigned long long)conn.pkts_sent);

    printf("verify: %s\n",
           X509_verify_cert_error_string(SSL_get_verify_result(ssl)));
    ERR_print_errors_fp(stderr);
    
    if (ok) {
        qlite_close(&conn, false, 0, "done");
        ql_conn_tick(&conn, ql_now_ms());
    }
    ql_conn_free(&conn);
    SSL_CTX_free(ctx);
    return ok ? 0 : 1;
}