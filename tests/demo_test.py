import socket,base64,json
import random, string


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
        
    except Exception as e:
        print(f"An error occurred: {e}")
        
    finally:
        # Close the socket
        sock.close()
        print("Socket closed.")


if __name__ == "__main__":
    import sys
    ip, port = sys.argv[1], int(sys.argv[2])
    test_one_client_connect(ip, port)