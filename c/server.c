#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <process.h>
#pragma comment(lib, "ws2_32.lib")

#define BACKLOG 10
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

void client_handler(void *arg) {
    SOCKET client_sock = *(SOCKET*)arg;
    free(arg);

    struct sockaddr_in peer;
    int plen = sizeof(peer);
    getpeername(client_sock, (struct sockaddr*)&peer, &plen);

    char peerip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &peer.sin_addr, peerip, sizeof(peerip));
    printf("[+] Connected: %s:%d (sock=%d)\n", peerip, ntohs(peer.sin_port), (int)client_sock);

    uint8_t buf[MAX_PAYLOAD];
    uint32_t len;

    while (1) {
        if (recv_encrypted_message(client_sock, buf, &len) < 0) {
            len = 0; // Treat as empty message if error
        }

        printf("[<] Received from %s:%d (%u bytes): ", peerip, ntohs(peer.sin_port), len);
        if (len > 0) fwrite(buf, 1, len, stdout);
        printf("\n");

        char acktext[128];
        int acklen = snprintf(acktext, sizeof(acktext), "ACK: received %u bytes", len);
        if (acklen < 0) acklen = 0;
        printf("[>] Sending ACK to %s:%d: %.*s\n", peerip, ntohs(peer.sin_port), acklen, acktext);

        if (send_encrypted_message(client_sock, (uint8_t*)acktext, (uint32_t)acklen) < 0) {
            printf("[!] Failed to send ACK\n");
            break;
        }
    }

    closesocket(client_sock);
    printf("[-] Connection closed (sock=%d)\n", (int)client_sock);
    _endthread();
}

int main(int argc, char *argv[]) {
    if (argc != 2) { printf("Usage: %s <port>\n", argv[0]); return 1; }
    int port = atoi(argv[1]);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) { printf("WSAStartup failed\n"); return 1; }

    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_sock == INVALID_SOCKET) { printf("socket() failed\n"); WSACleanup(); return 1; }

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(listen_sock, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        printf("bind() failed\n"); closesocket(listen_sock); WSACleanup(); return 1;
    }

    if (listen(listen_sock, BACKLOG) == SOCKET_ERROR) {
        printf("listen() failed\n"); closesocket(listen_sock); WSACleanup(); return 1;
    }

    printf("[*] Server listening on port %d\n", port);

    while (1) {
        struct sockaddr_in client_addr;
        int csz = sizeof(client_addr);
        SOCKET client_sock = accept(listen_sock, (struct sockaddr*)&client_addr, &csz);
        if (client_sock == INVALID_SOCKET) continue;

        SOCKET *pclient = malloc(sizeof(SOCKET));
        *pclient = client_sock;
        _beginthread(client_handler, 0, pclient);
    }

    closesocket(listen_sock);
    WSACleanup();
    return 0;
}
