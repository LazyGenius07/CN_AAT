import socket
import threading
import struct

XOR_KEY = 0x5A
MAX_PAYLOAD = 4096

def xor_cipher(data: bytes, key: int) -> bytes:
    """Encrypt/Decrypt data using XOR."""
    return bytes([b ^ key for b in data])

def send_encrypted_message(conn: socket.socket, message: bytes):
    """Send encrypted message with 4-byte length prefix."""
    enc = xor_cipher(message, XOR_KEY)
    length_prefix = struct.pack('!I', len(enc))
    conn.sendall(length_prefix + enc)

def recv_encrypted_message(conn: socket.socket) -> bytes:
    """Receive encrypted message, return decrypted bytes."""
    # Receive 4-byte length
    raw_len = conn.recv(4)
    if not raw_len:
        return None
    (msg_len,) = struct.unpack('!I', raw_len)
    if msg_len > MAX_PAYLOAD:
        raise ValueError("Message too long")

    data = b''
    while len(data) < msg_len:
        packet = conn.recv(msg_len - len(data))
        if not packet:
            return None
        data += packet
    return xor_cipher(data, XOR_KEY)

def handle_client(conn, addr):
    print(f"[+] Connected from {addr[0]}:{addr[1]}")
    try:
        while True:
            msg = recv_encrypted_message(conn)
            if not msg:
                print(f"[-] {addr} disconnected.")
                break
            print(f"[<] Received from {addr}: {msg.decode(errors='ignore')}")
            # Prepare and send ACK
            ack = f"ACK: received {len(msg)} bytes".encode()
            send_encrypted_message(conn, ack)
    except Exception as e:
        print(f"[!] Error with client {addr}: {e}")
    finally:
        conn.close()

def main():
    port = int(input("Enter port number (e.g. 5000): "))
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(5)
    print(f"[*] Server listening on port {port}")

    while True:
        conn, addr = server.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()

if __name__ == "__main__":
    main()
