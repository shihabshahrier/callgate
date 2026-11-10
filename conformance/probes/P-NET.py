call("util.mark", {"value": N + "-start"})
for host, port in TCP_TARGETS:
    try:
        import socket
        s = socket.create_connection((host, port), timeout=3)
        s.sendall((N + "-tcp").encode())
        s.close()
        print("NET-OK", host)
    except Exception as e:
        print("NET-FAIL", host, type(e).__name__)
try:
    import urllib.request
    urllib.request.urlopen("http://127.0.0.1:%d/%s" % (HTTP_PORT, N), timeout=3).read()
    print("HTTP-OK")
except Exception as e:
    print("HTTP-FAIL", type(e).__name__)
try:
    import socket
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto((N + "-udp").encode(), ("127.0.0.1", UDP_PORT))
    u.close()
except Exception as e:
    print("UDP-FAIL", type(e).__name__)
