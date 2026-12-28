"""Lightweight local UDP relay that prepends AmneziaWG-style junk packets before WireGuard handshakes."""
from __future__ import annotations

import os
import random
import socket
import threading
import time

WG_HANDSHAKE_INIT_LEN = 148
WG_HANDSHAKE_INIT_PREFIX = b"\x01\x00\x00\x00"


def _local_bind_ip() -> str:
    """Pick the primary LAN IPv4 so sing-box with auto_detect_interface can reach the relay."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


class AmneziaRelay:
    """Forwards WireGuard UDP packets while injecting random junk packets before each handshake."""

    def __init__(
        self,
        remote_ip: str,
        remote_port: int,
        junk_count: int = 5,
        junk_min: int = 40,
        junk_max: int = 120,
    ) -> None:
        self.remote_ip = remote_ip
        self.remote_port = int(remote_port)
        self.junk_count = junk_count
        self.junk_min = junk_min
        self.junk_max = junk_max
        self._stop = threading.Event()
        self._local_sock: socket.socket | None = None
        self._remote_sock: socket.socket | None = None
        self._client_addr: tuple[str, int] | None = None

    def start(self) -> tuple[str, int]:
        bind_ip = _local_bind_ip()
        self._local_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._local_sock.bind((bind_ip, 0))
        self._local_sock.settimeout(0.5)
        local_port = self._local_sock.getsockname()[1]

        self._remote_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._remote_sock.settimeout(0.5)

        threading.Thread(target=self._local_to_remote, daemon=True).start()
        threading.Thread(target=self._remote_to_local, daemon=True).start()
        return bind_ip, local_port

    def _send_junk(self) -> None:
        assert self._remote_sock is not None
        for _ in range(self.junk_count):
            size = random.randint(self.junk_min, self.junk_max)
            self._remote_sock.sendto(os.urandom(size), (self.remote_ip, self.remote_port))
        time.sleep(0.04)

    def _local_to_remote(self) -> None:
        assert self._local_sock is not None and self._remote_sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._local_sock.recvfrom(65535)
                self._client_addr = addr
                if len(data) == WG_HANDSHAKE_INIT_LEN and data[:4] == WG_HANDSHAKE_INIT_PREFIX:
                    self._send_junk()
                self._remote_sock.sendto(data, (self.remote_ip, self.remote_port))
            except socket.timeout:
                continue
            except OSError:
                break

    def _remote_to_local(self) -> None:
        assert self._local_sock is not None and self._remote_sock is not None
        while not self._stop.is_set():
            try:
                data, _ = self._remote_sock.recvfrom(65535)
                if self._client_addr is not None:
                    self._local_sock.sendto(data, self._client_addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self) -> None:
        self._stop.set()
        for s in (self._local_sock, self._remote_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        self._local_sock = None
        self._remote_sock = None
