#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

#define MAX_PAYLOAD 4096
#define XOR_KEY 0x5A

int send_all(SOCKET sock, const uint8_t *buf, size_t len) {
    size_t total = 0;
    while (total < len) {
        int sent = send(sock, (const char*)(buf + total), (int)(len - total), 0);
        if (sent <= 0) return -1;
        total += sent;
    }
    return 0;
}

int recv_all(SOCKET sock, uint8_t *buf, size_t len) {
    size_t total = 0;
    while (total < len) {
        int rec = recv(sock, (char*)(buf + total), (int)(len - total), 0);
        if (rec <= 0) return -1;
        total += rec;
    }
    return 0;
}

void xor_cipher(uint8_t *data, size_t len, uint8_t key) {
    for (size_t i = 0; i < len; ++i)
        data[i] ^= key;
}

int send_encrypted_message(SOCKET sock, const uint8_t *payload, uint32_t payload_len) {
    if (payload_len > MAX_PAYLOAD) return -1;
    uint8_t *enc = malloc(payload_len);
    if (!enc) return -1;
    memcpy(enc, payload, payload_len);
    xor_cipher(enc, payload_len, XOR_KEY);

    uint32_t netlen = htonl(payload_len);
    if (send_all(sock, (uint8_t*)&netlen, sizeof(netlen)) < 0) { free(enc); return -1; }
    if (send_all(sock, enc, payload_len) < 0) { free(enc); return -1; }

    free(enc);
    return 0;
}

int recv_encrypted_message(SOCKET sock, uint8_t *outbuf, uint32_t *out_len) {
    uint32_t netlen;
    if (recv_all(sock, (uint8_t*)&netlen, sizeof(netlen)) < 0) { *out_len = 0; return -1; }
    uint32_t payload_len = ntohl(netlen);
    if (payload_len > MAX_PAYLOAD) { *out_len = 0; return -1; }
    if (recv_all(sock, outbuf, payload_len) < 0) { *out_len = 0; return -1; }
    xor_cipher(outbuf, payload_len, XOR_KEY);
    *out_len = payload_len;
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc != 3) { fprintf(stderr, "Usage: %s <server-ip> <port>\n", argv[0]); return 1; }

    const char *server_ip = argv[1];
    int port = atoi(argv[2]);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) { fprintf(stderr, "WSAStartup failed\n"); return 1; }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET) { fprintf(stderr, "socket() failed\n"); WSACleanup(); return 1; }

    struct sockaddr_in server;
    server.sin_family = AF_INET;
    server.sin_port = htons((u_short)port);
    if (inet_pton(AF_INET, server_ip, &server.sin_addr) <= 0) {
        fprintf(stderr, "Invalid server IP\n"); closesocket(sock); WSACleanup(); return 1;
    }

    if (connect(sock, (struct sockaddr*)&server, sizeof(server)) == SOCKET_ERROR) {
        fprintf(stderr, "connect() failed\n"); closesocket(sock); WSACleanup(); return 1;
    }

    printf("[*] Connected to %s:%d\n", server_ip, port);
    printf("Type messages (Ctrl+C to quit)\n");

    char line[2048];
    uint8_t buf[MAX_PAYLOAD];
    uint32_t rlen;

    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        if (len > 0 && line[len-1] == '\n') { line[len-1] = '\0'; len--; }

        if (send_encrypted_message(sock, (uint8_t*)line, (uint32_t)len) < 0) {
            fprintf(stderr, "[!] Failed to send message\n");
            break;
        }

        if (recv_encrypted_message(sock, buf, &rlen) < 0) {
            fprintf(stderr, "[!] Failed to receive ACK\n");
            break;
        }

        printf("[>] Server ACK (%u bytes): ", rlen);
        fwrite(buf, 1, rlen, stdout);
        printf("\n");
    }

    closesocket(sock);
    WSACleanup();
    return 0;
}
