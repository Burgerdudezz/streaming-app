"""
daemon.backend
~~~~~~~~~~~~~~~~~

Backend daemon supporting raw socket networking on LAN interfaces and
standard TCP sockets for localhost development.
"""

import socket
import threading
import asyncio
import inspect
import selectors

from .response import *
from .httpadapter import HttpAdapter
from .dictionary import CaseInsensitiveDict

from streaprous_socket.streaprous_raw_connection import (
    create_raw_socket,
    accept,
    run_conn_recv,
    run_conn_send,
    close_connection,
    DEFAULT_INTERFACE_NAME,
)

sel = selectors.DefaultSelector()
mode_async = "threading"


def handle_client(ip, port, conn, addr, routes):
    """Handle standard TCP client connection in a worker thread."""
    print("[Backend] Invoke handle_client accepted connection from {}".format(addr))
    daemon = HttpAdapter(ip, port, conn, addr, routes)
    daemon.handle_client(conn, addr, routes)


def handle_client_callback(server, ip, port, conn, addr, routes):
    """Callback wrapper for selector-based client handling."""
    print("[Backend] Invoke handle_client_callback accepted connection from {}".format(addr))
    daemon = HttpAdapter(ip, port, conn, addr, routes)
    daemon.handle_client(conn, addr, routes)


def handle_client_raw(server, conn_info, routes):
    """Handle raw socket client connection in a worker thread."""
    print(
        "[Backend] Invoke handle_client_raw for {}:{}".format(
            conn_info.client_ip, conn_info.client_port
        )
    )
    daemon = HttpAdapter(
        conn_info.server_ip,
        conn_info.server_port,
        None,
        (conn_info.client_ip, conn_info.client_port),
        routes,
    )
    daemon.conn_info = conn_info
    daemon.raw_socket = server
    daemon.handle_client_raw(server, conn_info, routes)


async def handle_client_coroutine(reader, writer, routes=None):
    """Coroutine handler for asynchronous server mode."""
    addr = writer.get_extra_info("peername")
    print("[Backend] Invoke handle_client_coroutine accepted connection from {}".format(addr))
    daemon = HttpAdapter(None, None, None, addr, routes or {})
    await daemon.handle_client_coroutine(reader, writer)
    writer.close()
    await writer.wait_closed()


async def async_server(ip="0.0.0.0", port=7000, routes={}):
    print("[Backend] async_server **ASYNC** listening on port {}".format(port))
    if routes:
        print("[Backend] route settings")
        for key, value in routes.items():
            is_co = "**ASYNC** " if inspect.iscoroutinefunction(value) else ""
            print("   + ('{}', '{}'): {}{}".format(key[0], key[1], is_co, str(value)))

    server = await asyncio.start_server(
        lambda r, w: handle_client_coroutine(r, w, routes), ip, port
    )
    async with server:
        await server.serve_forever()


def run_backend(ip, port, routes, interface=None):
    """Start backend server using raw sockets on external IPs or standard sockets on localhost."""
    global mode_async
    print("[Backend] run_backend with routes={}".format(routes))

    if mode_async == "coroutine":
        asyncio.run(async_server(ip, port, routes))
        return

    is_localhost = (
        ip == "127.0.0.1" or ip == "::1" or ip.startswith("127.") or ip == "localhost"
    )
    if is_localhost:
        run_backend_standard(ip, port, routes)
        return

    from start_backend import detect_interface, setup_rst_block

    if interface is None:
        interface = detect_interface(ip)

    try:
        setup_rst_block(ip, port)
    except Exception:
        pass

    try:
        server = create_raw_socket()
        print("[Backend] Listening on {}:{} (interface={})".format(ip, port, interface))
        if routes:
            print("[Backend] route settings")
            for key, value in routes.items():
                is_co = "**ASYNC** " if inspect.iscoroutinefunction(value) else ""
                print("   + ('{}', '{}'): {}{}".format(key[0], key[1], is_co, str(value)))

        while True:
            conn_info = accept(server, ip, port, interface)
            if conn_info is None:
                continue

            print(
                "[Backend] Accepted connection from {}:{}".format(
                    conn_info.client_ip, conn_info.client_port
                )
            )
            client_thread = threading.Thread(
                target=handle_client_raw,
                args=(server, conn_info, routes),
                daemon=True,
            )
            client_thread.start()

    except socket.error as e:
        print("Socket error: {}".format(e))
    except PermissionError:
        print("Permission error: Raw sockets require root privileges (sudo)")
    except Exception as e:
        print("Error: {}".format(e))


def run_backend_standard(ip, port, routes):
    """Start backend server using standard TCP sockets."""
    global mode_async
    print("[Backend] run_backend_standard with routes={}".format(routes))

    if mode_async == "coroutine":
        asyncio.run(async_server(ip, port, routes))
        return

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server.bind((ip, port))
        server.listen(50)
        print("[Backend] Listening on {}:{}".format(ip, port))

        if routes:
            print("[Backend] route settings")
            for key, value in routes.items():
                is_co = "**ASYNC** " if inspect.iscoroutinefunction(value) else ""
                print("   + ('{}', '{}'): {}{}".format(key[0], key[1], is_co, str(value)))

        if mode_async == "callback":
            sel.register(
                server, selectors.EVENT_READ, (handle_client_callback, ip, port, routes)
            )

        while True:
            conn, addr = server.accept()
            print("[Backend] Accepted connection from {}:{}".format(addr[0], addr[1]))
            client_thread = threading.Thread(
                target=handle_client,
                args=(ip, port, conn, addr, routes),
                daemon=True,
            )
            client_thread.start()

    except socket.error as e:
        print("Socket error: {}".format(e))
    except Exception as e:
        print("Error: {}".format(e))
    finally:
        server.close()


def create_backend(ip, port, routes={}, interface=None):
    """Entry point for creating and running the backend server."""
    run_backend(ip, port, routes, interface)