import dataclasses
import socket
import struct


@dataclasses.dataclass
class DnsHeader:
    id: int = 1234
    qr: int = 1
    opcode: int = 0
    aa: int = 0
    tc: int = 0
    rd: int = 0
    ra: int = 0
    z: int = 0
    rcode: int = 0
    qdcount: int = 0
    ancount: int = 0
    nscount: int = 0
    arcount: int = 0

    def encode(self) -> bytes:
        byte3_integer = (
            (self.qr << 7)
            + (self.opcode << 3)
            + (self.aa << 2)
            + (self.tc << 1)
            + self.rd
        )

        byte4_integer = (self.ra << 7) + (self.z << 4) + self.rcode

        return struct.pack(
            ">HBBHHHH",
            self.id,
            byte3_integer,
            byte4_integer,
            self.qdcount,
            self.ancount,
            self.nscount,
            self.arcount,
        )


def main() -> None:
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.bind(("127.0.0.1", 2053))

    while True:
        try:
            buf, source = udp_socket.recvfrom(512)
            response = DnsHeader(id=1234, qdcount=1).encode() + buf[12:]
            udp_socket.sendto(response, source)
        except Exception as e:
            print(f"Error receiving data: {e}")
            break


if __name__ == "__main__":
    main()
