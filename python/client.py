import socket
import struct
import sys

XOR_KEY = 0x5A
MAX_PAYLOAD = 4096

def xor_cipher(data: bytes, key: int) -> bytes:
    """Encrypt/Decrypt data using XOR."""
    return bytes([b ^ key for b in data])

def send_encrypted_message(sock: socket.socket, message: bytes):
    """Send encrypted message with 4-byte length prefix."""
    enc = xor_cipher(message, XOR_KEY)
    sock.sendall(struct.pack('!I', len(enc)) + enc)

def recv_encrypted_message(sock: socket.socket) -> bytes:
    """Receive encrypted message and decrypt."""
    raw_len = sock.recv(4)
    if not raw_len:
        return None
    (msg_len,) = struct.unpack('!I', raw_len)
    data = b''
    while len(data) < msg_len:
        packet = sock.recv(msg_len - len(data))
        if not packet:
            return None
        data += packet
    return xor_cipher(data, XOR_KEY)

def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <server_ip> <port>")
        sys.exit(1)
    server_ip = sys.argv[1]
    port = int(sys.argv[2])

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((server_ip, port))
    print(f"[*] Connected to {server_ip}:{port}")
    print("Type a message and press Enter to send (Ctrl+C to quit).")

    try:
        while True:
            msg = input("> ")
            if not msg:
                continue
            send_encrypted_message(sock, msg.encode())
            ack = recv_encrypted_message(sock)
            if not ack:
                print("[!] Server closed connection.")
                break
            print(f"[>] Server ACK: {ack.decode(errors='ignore')}")
    except KeyboardInterrupt:
        print("\n[!] Client exiting.")
    finally:
        sock.close()

if __name__ == "__main__":
    main()
