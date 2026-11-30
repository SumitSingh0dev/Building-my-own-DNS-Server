import socket
import struct


def parse_question_name(buf: bytes, offset: int = 12) -> tuple[bytes, int]:
    """Extract the raw question name bytes and the ending offset."""
    idx = offset
    while idx < len(buf) and buf[idx] != 0:
        length = buf[idx]
        idx += 1 + length
    idx += 1  # include null terminator
    return buf[offset:idx], idx


def main() -> None:
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.bind(("127.0.0.1", 2053))

    while True:
        try:
            buf, source = udp_socket.recvfrom(512)
            if len(buf) < 12:
                continue

            # Unpack DNS query header
            query_id, query_flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", buf[:12])

            # Extract query flags
            rd = (query_flags >> 8) & 1
            opcode = (query_flags >> 11) & 0xF
            rcode = 0 if opcode == 0 else 4

            # Response flags: QR=1 (Response), AA=0, TC=0, echo RD, RA=0, Z=0, RCODE
            resp_flags = (
                (1 << 15)            # QR: 1 (Response)
                | (opcode << 11)     # OPCODE
                | (0 << 10)          # AA: 0
                | (0 << 9)           # TC: 0
                | (rd << 8)          # RD copied from request
                | (0 << 7)           # RA: 0
                | (0 << 4)           # Z: 0
                | rcode              # RCODE: 0 (or 4 if opcode != 0)
            )

            # Extract question section
            qname, end_qname_idx = parse_question_name(buf, 12)
            question_bytes = buf[12:end_qname_idx + 4]

            # Build Answer section (Type A, Class IN, TTL 60, IP 8.8.8.8)
            answer_bytes = (
                qname
                + struct.pack("!HHIH", 1, 1, 60, 4)
                + socket.inet_aton("8.8.8.8")
            )

            # Header: ID, flags, QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
            header = struct.pack("!HHHHHH", query_id, resp_flags, 1, 1, 0, 0)
            response = header + question_bytes + answer_bytes

            udp_socket.sendto(response, source)
        except Exception as e:
            print(f"Error handling request: {e}")


if __name__ == "__main__":
    main()
