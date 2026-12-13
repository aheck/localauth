"""Integration tests for the Linux server wrapper."""
import contextlib
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

ACCEPT, CONNECT = map(os.path.abspath, sys.argv[1:3])
del sys.argv[1:3]
USER = pwd.getpwuid(os.geteuid()).pw_name


class AcceptWrapper(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="accept test ")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    @contextlib.contextmanager
    def server(self, *args):
        command = [ACCEPT, "--allow", USER, "--directory", str(self.directory),
                   "--timeout", "2", "--", sys.executable, "-u", *args]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0], "Server startup timeout")
                ready = proc.stdout.readline().decode()
                if not ready:
                    self.fail(proc.communicate(timeout=3)[1])
                yield proc, ready
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.communicate(timeout=5)

    @contextlib.contextmanager
    def connection(self, port, host="127.0.0.1"):
        with socket.create_connection((host, port), timeout=5) as sock:
            with sock.makefile("rb") as stream:
                self.assertEqual(stream.readline(), b"LocalAuth 1.0\n")
                yield sock, stream

    def request(self, sock, stream):
        sock.sendall(f"AUTH {USER}\n".encode())
        line = stream.readline().decode().rstrip()
        self.assertTrue(line.startswith("CHALLENGE "))
        path = Path(line.removeprefix("CHALLENGE "))
        self.assertEqual(path.parent, self.directory)
        return path.read_bytes()

    def test_unmodified_http_server(self):
        public = self.directory / "public"
        public.mkdir()
        (public / "index.html").write_text("private page")
        with self.server("-m", "http.server", "0", "--bind", "127.0.0.1",
                         "--directory", str(public)) as (proc, ready):
            port = int(re.search(r"port (\d+)", ready).group(1))
            with self.connection(port) as (sock, stream):
                sock.sendall(b"GET / HTTP/1.0\r\n")
                self.assertEqual(stream.read(), b"")
            with self.connection(port) as (sock, stream):
                self.request(sock, stream)
                sock.sendall(b"RESPONSE bad\n")
                self.assertEqual(stream.readline(), b"AUTH FAILED\n")
                self.assertEqual(stream.read(), b"")
            with self.connection(port) as (sock, stream):
                sock.sendall(b"AUTH localauth-no-such-user\n")
                self.assertEqual(stream.readline(), b"AUTH FAILED\n")
            with self.connection(port) as (sock, stream):
                self.request(sock, stream)
                self.assertEqual(stream.read(), b"")  # Handshake deadline
            self.assertEqual(list(self.directory.iterdir()), [public])
            cmd = [CONNECT, "--directory", str(self.directory), "--port", str(port), "--"]
            url = f"http://127.0.0.1:{port}/"
            if shutil.which("curl"):
                cmd += ["curl", "-q", "--noproxy", "*", "-fsS", url]
            else:
                cmd += [sys.executable, "-c", """
import http.client, sys
c = http.client.HTTPConnection('127.0.0.1', int(sys.argv[1]))
c.request('GET', '/')
sys.stdout.buffer.write(c.getresponse().read())
""", str(port)]
            result = subprocess.run(cmd, capture_output=True, timeout=6)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"private page")
            self.assertIsNone(proc.poll())

    def test_both_calls_and_multiple_ports(self):
        # Exercise libc directly, independent of which API Python uses internally.
        with self.server("-c", """
import ctypes, os, socket
libc = ctypes.CDLL(None, use_errno=True)
listeners = [socket.socket(), socket.socket()]
for s in listeners:
    s.bind(('127.0.0.1', 0))
    s.listen()
print(*(s.getsockname()[1] for s in listeners))
for index, s in enumerate(listeners):
    if index == 0:
        fd = libc.accept(s.fileno(), None, None)
    else:
        fd = libc.accept4(s.fileno(), None, None, socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK)
    assert fd >= 0, ctypes.get_errno()
    assert os.get_blocking(fd) == (index == 0)
    assert os.get_inheritable(fd) == (index == 0)
    with socket.socket(fileno=fd) as peer:
        peer.settimeout(3)
        peer.sendall(peer.recv(4))
""") as (proc, ready):
            for port in map(int, ready.split()):
                with self.connection(port) as (sock, stream):
                    token = self.request(sock, stream)
                    sock.sendall(b"RESPONSE " + token + b"\0a\nb")
                    self.assertEqual(stream.readline(), b"AUTH OK\n")
                    self.assertEqual(stream.read(4), b"\0a\nb")
            self.assertEqual(proc.wait(timeout=4), 0, proc.stderr.read())

    @unittest.skipUnless(socket.has_ipv6, "IPv6 unavailable")
    def test_ipv6(self):
        with socket.socket(socket.AF_INET6) as probe:
            try:
                probe.bind(("::1", 0))
            except OSError:
                self.skipTest("IPv6 loopback unavailable")
        with self.server("-c", """
import socket
with socket.socket(socket.AF_INET6) as listener:
    listener.bind(('::1', 0))
    listener.listen()
    print(listener.getsockname()[1])
    with listener.accept()[0] as peer:
        peer.sendall(b'hello')
""") as (_, port):
            with self.connection(int(port), "::1") as (sock, stream):
                token = self.request(sock, stream)
                sock.sendall(b"RESPONSE " + token)
                self.assertEqual(stream.readline(), b"AUTH OK\n")
                self.assertEqual(stream.read(), b"hello")

    def test_unix_socket(self):
        path = str(self.directory / "local.sock")
        with self.server("-c", """
import socket, sys
with socket.socket(socket.AF_UNIX) as s:
    s.bind(sys.argv[1])
    s.listen()
    print('ready')
    with s.accept()[0] as peer:
        peer.sendall(b'unix')
""", path) as (_, ready):
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(3)
                sock.connect(path)
                self.assertEqual(sock.recv(100), b"unix")

    def test_invalid_configuration(self):
        for args in [[], ["--allow", "localauth-no-such-user"], ["--allow", USER, "--port", "1234"]]:
            result = subprocess.run([ACCEPT, *args, "--", "true"], capture_output=True, timeout=4)
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
