import socket,base64,json
import random, string
import threading
import time
from streaprous_socket import streaprous_reliability as R
from streaprous_socket.streaprous_raw_connection import build_ip_header, build_tcp_packet
from streaprous_socket.streaprous_flow_control import flow


def test_one_client_connect(ip,port=9000):
    """
    Test function to simulate a client connecting to a server.
    """
    # Create a TCP socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(30)
    
    try:
        # Connect to the server
        sock.connect((ip, port))
        print(f"Connected to {ip}:{port}")

        text = ''.join(random.choices(string.ascii_letters + string.digits, k=100000))
        body=text.encode('utf-8')
        auth = base64.b64encode(b"admin:password").decode('utf-8')
        headers = (f"POST /api/upload HTTP/1.1\r\n"
           f"Host: {ip}:{port}\r\n"
           f"Authorization: Basic {auth}\r\n"
           f"X-Filename: sample.txt\r\n"
           f"Content-Length: {len(body)}\r\n"
           f"\r\n")    

        sock.sendall(headers.encode()+body)

        response = b""
        while True:
            chunk= sock.recv(4096)
            if len(chunk) == 0:
                break
            response += chunk

        resp_body = response.split(b"\r\n\r\n", 1)[1]
        size = json.loads(resp_body)["size"]            # add: import json
        print("PASS" if size == len(body) else "FAIL", f"- sent {len(body)} bytes, server got {size}")
        return size == len(body)

    except Exception as e:
        print(f"An error occurred: {e}")
        return False

    finally:
        # Close the socket
        sock.close()
        print("Socket closed.")



def multi_client_test(ip, port=9000, num_clients=10):
    """
    Test function to simulate multiple clients connecting to a server concurrently.
    """
    threads = []
    results = []
    def helper():
        results.append(test_one_client_connect(ip, port))
    start = time.time()
    for i in range(num_clients):
        thread = threading.Thread(target=helper)
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()
    elapsed = time.time() - start
    passed = results.count(True)

    print(f"{passed}/{num_clients} clients passed")
    print(f"Total data: {num_clients * 100000} bytes in {elapsed:.2f}s")
    print(f"Throughput: {num_clients * 100000 / elapsed / 1024:.1f} KB/s")

ME, PEER = "10.0.0.1", "10.0.0.2"
MY_PORT, PEER_PORT = 5000, 6000
SEQ = 1000

def ack(ack_seq, window):
    """A hand-made ACK from the fake receiver."""
    return build_ip_header(PEER, ME, socket.IPPROTO_TCP, 20) + build_tcp_packet(
        PEER, ME, PEER_PORT, MY_PORT, seq=0, ack_seq=ack_seq, ack=1, rcv_wnd=window)

class FakeReceiver:
    """Pretends to be the socket. After the first send, it drops the replies into pkt_queue."""
    def __init__(self, replies):
        self.replies = replies
        self.sends = 0
    def sendto(self, packet, addr):
        self.sends += 1
        if self.sends == 1:
            q = R.get_packet_queue((PEER, PEER_PORT))
            for a in self.replies:
                q.put((a, None))

def dup_ack_test(name, replies, expected_retransmits):
    flow[(PEER, PEER_PORT)] = {"peer_rwnd": 20000, "unanswered_probes": 0, "last_probe": 0.0}
    R.congestion.pop((PEER, PEER_PORT), None)       # fresh cwnd for each case
    s = FakeReceiver(replies)
    R.reliable_send(s, ME, PEER, MY_PORT, PEER_PORT, SEQ, 0, b"x" * 1000)
    retransmits = s.sends - 1
    print("PASS" if retransmits == expected_retransmits else "FAIL",
          f"- {name}: {retransmits} retransmits (expected {expected_retransmits})")

def all_dup_ack_tests():
    done = ack(SEQ + 1000, 65535)                   # final ACK so reliable_send can return
    dup_ack_test("window update", [ack(SEQ, 30000), ack(SEQ, 40000), ack(SEQ, 50000), done], 0)
    dup_ack_test("zero window", [ack(SEQ, 0)] * 4 + [done], 0)
    dup_ack_test("real loss", [ack(SEQ, 20000)] * 3 + [done], 1)


if __name__ == "__main__":
    import sys
    all_dup_ack_tests()
    if len(sys.argv) == 3:                          # network tests need a running server
        ip, port = sys.argv[1], int(sys.argv[2])
        test_one_client_connect(ip, port)
        multi_client_test(ip, port, 20)