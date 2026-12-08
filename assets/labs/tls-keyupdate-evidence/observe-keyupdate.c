/* Observe normal TLS 1.3 KeyUpdate with an OpenSSL memory BIO pair. */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

struct trace {
    unsigned int client_hellos;
    unsigned int sent_updates;
    unsigned int received_updates;
    unsigned int sent_flag;
    unsigned int received_flag;
};

static void record_message(int sending, int version, int content_type,
                           const void *buffer, size_t length, SSL *ssl,
                           void *argument)
{
    const unsigned char *message = buffer;
    struct trace *trace = argument;
    (void)version;
    (void)ssl;

    if (content_type != SSL3_RT_HANDSHAKE || length < 4)
        return;
    if (sending && message[0] == SSL3_MT_CLIENT_HELLO)
        trace->client_hellos++;
    if (message[0] != SSL3_MT_KEY_UPDATE || length != 5)
        return;
    if (sending) {
        trace->sent_updates++;
        trace->sent_flag = message[4];
    } else {
        trace->received_updates++;
        trace->received_flag = message[4];
    }
    printf("  client %s KeyUpdate request_update=%u\n",
           sending ? "sent" : "received", (unsigned int)message[4]);
}

static int advance(SSL *peer)
{
    if (SSL_is_init_finished(peer))
        return 1;
    int result = SSL_do_handshake(peer);
    if (result == 1)
        return 1;
    int error = SSL_get_error(peer, result);
    return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

static int transfer(SSL *sender, SSL *receiver, const char *message)
{
    char received[64];
    size_t written = 0, length = 0, expected = strlen(message);
    return SSL_write_ex(sender, message, expected, &written) == 1
        && written == expected
        && SSL_read_ex(receiver, received, sizeof(received), &length) == 1
        && length == expected && memcmp(received, message, expected) == 0;
}

static int trial(SSL_CTX *client_context, SSL_CTX *server_context,
                 const char *label, int update)
{
    SSL *client = SSL_new(client_context);
    SSL *server = SSL_new(server_context);
    BIO *client_bio = NULL, *server_bio = NULL;
    struct trace trace = {0};
    int ok = 0;

    printf("%s\n", label);
    if (!client || !server || !SSL_set1_host(client, "localhost")
        || !BIO_new_bio_pair(&client_bio, 0, &server_bio, 0))
        goto done;

    SSL_set_bio(client, client_bio, client_bio);
    SSL_set_bio(server, server_bio, server_bio);
    client_bio = server_bio = NULL;
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    SSL_set_msg_callback(client, record_message);
    SSL_set_msg_callback_arg(client, &trace);

    for (int i = 0; i < 64; i++) {
        if (SSL_is_init_finished(client) && SSL_is_init_finished(server))
            break;
        if (!advance(client) || !advance(server))
            goto done;
    }
    if (!SSL_is_init_finished(client) || !SSL_is_init_finished(server)
        || SSL_version(client) != TLS1_3_VERSION
        || SSL_get_verify_result(client) != X509_V_OK
        || !transfer(server, client, "before from server")
        || !transfer(client, server, "before from client"))
        goto done;

    if (update >= 0 && !SSL_key_update(client, update))
        goto done;
    if (!transfer(client, server, "after from client")
        || !transfer(server, client, "after from server"))
        goto done;
    ok = trace.client_hellos == 1
        && trace.sent_updates == (update >= 0 ? 1U : 0U)
        && trace.received_updates == (update == SSL_KEY_UPDATE_REQUESTED ? 1U : 0U)
        && (update < 0 || trace.sent_flag == (unsigned int)update)
        && trace.received_flag == 0;

done:
    printf("  %s · ClientHello=%u sent=%u received=%u\n",
           ok ? "PASS" : "FAIL", trace.client_hellos,
           trace.sent_updates, trace.received_updates);
    if (!ok)
        ERR_print_errors_fp(stderr);
    BIO_free(client_bio);
    BIO_free(server_bio);
    SSL_free(client);
    SSL_free(server);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s local-cert.pem local-key.pem\n", argv[0]);
        return 2;
    }
    SSL_CTX *client = SSL_CTX_new(TLS_client_method());
    SSL_CTX *server = SSL_CTX_new(TLS_server_method());
    int ok = 0;

    if (!client || !server
        || !SSL_CTX_set_min_proto_version(client, TLS1_3_VERSION)
        || !SSL_CTX_set_max_proto_version(client, TLS1_3_VERSION)
        || !SSL_CTX_set_min_proto_version(server, TLS1_3_VERSION)
        || !SSL_CTX_set_max_proto_version(server, TLS1_3_VERSION)
        || !SSL_CTX_set_num_tickets(server, 0)
        || !SSL_CTX_load_verify_locations(client, argv[1], NULL)
        || !SSL_CTX_use_certificate_file(server, argv[1], SSL_FILETYPE_PEM)
        || !SSL_CTX_use_PrivateKey_file(server, argv[2], SSL_FILETYPE_PEM)
        || !SSL_CTX_check_private_key(server)) {
        ERR_print_errors_fp(stderr);
    } else {
        SSL_CTX_set_verify(client, SSL_VERIFY_PEER, NULL);
        printf("%s · TLS 1.3 memory-only transport\n", OpenSSL_version(OPENSSL_VERSION));
        int control = trial(client, server, "Control: no update", -1);
        int one_way = trial(client, server, "Update my sending keys", SSL_KEY_UPDATE_NOT_REQUESTED);
        int both = trial(client, server, "Update and request a peer update", SSL_KEY_UPDATE_REQUESTED);
        ok = control && one_way && both;
    }
    SSL_CTX_free(client);
    SSL_CTX_free(server);
    return ok ? 0 : 1;
}
