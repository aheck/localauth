"""Linux wrapper tests with a real echo server and a small HTTP peer."""
import contextlib
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

WRAPPER, SERVER = map(os.path.abspath, sys.argv[1:3])
del sys.argv[1:3]
USER = pwd.getpwuid(os.geteuid()).pw_name


class Wrapper(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="local auth ")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def command(self, port):
        return [WRAPPER, "--port", str(port), "--directory", str(self.directory)]

    def test_echo(self):
        for denied in (False, True):
            with self.subTest(denied=denied), subprocess.Popen(
                [SERVER, "--once", "--port", "0", "--allow", USER, "--timeout", "3",
                 "--directory", str(self.directory)], stdout=subprocess.PIPE, text=True
            ) as server:
                port = int(server.stdout.readline().split(":")[-1])
                command = self.command(port)
                if denied:
                    command += ["--user", "localauth-missing-account"]
                result = subprocess.run(command + ["--", sys.executable, "-c", """
import os, socket, sys
with socket.create_connection(('127.0.0.1', int(sys.argv[1]))) as sock:
    assert os.get_blocking(sock.fileno())
    sock.sendall(b'hello\\n')
    assert sock.makefile('rb').readline() == b'hello\\n'
""", str(port)], capture_output=True, timeout=6)
                self.assertEqual(result.returncode == 0, not denied, result.stderr)
                self.assertEqual(server.wait(timeout=5), int(denied))
                self.assertFalse(list(self.directory.iterdir()))

    @contextlib.contextmanager
    def peer(self, program, target=True):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(4)
            port = listener.getsockname()[1]
            args = self.command(port if target else port - 1) + program(port)
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                try:
                    sock, _ = listener.accept()
                    with sock, sock.makefile("rb") as stream:
                        sock.settimeout(4)
                        yield sock, stream, process
                finally:
                    if process.poll() is None:
                        process.kill()

    def authenticate(self, sock, stream, payload=b""):
        sock.sendall(b"LocalAuth 1.0\n")
        self.assertEqual(stream.readline(), f"AUTH {USER}\n".encode())
        path = self.directory / f"localauth-{secrets.token_hex(16)}.challenge"
        token = secrets.token_hex(32).encode() + b"\n"
        # Linux POSIX ACL matching the same-account server fixture.
        acl = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHi", tag, perm, os.geteuid() if tag == 2 else -1)
            for tag, perm in [(1, 6), (2, 4), (4, 0), (16, 4), (32, 0)])
        path.touch(mode=0o600)
        os.setxattr(path, "system.posix_acl_access", acl)
        path.write_bytes(token)
        sock.sendall(f"CHALLENGE {path}\n".encode())
        self.assertEqual(stream.readline(), b"RESPONSE " + token)
        path.unlink()
        sock.sendall(b"AUTH OK\n" + payload)

    def test_first_bytes_and_unrelated_port(self):
        def client(port):
            return [sys.executable, "-c", """
import os, socket, sys
with socket.socket() as s:
    s.setblocking(False)
    s.connect(('127.0.0.1', int(sys.argv[1])))
    assert not os.get_blocking(s.fileno())
    s.settimeout(3)
    sys.stdout.buffer.write(s.makefile('rb').read(4))
""" if target else """
import socket, sys
with socket.create_connection(('127.0.0.1', int(sys.argv[1]))) as s:
    sys.stdout.buffer.write(s.makefile('rb').read(4))
""", str(port)]
        for target in (True, False):
            with self.subTest(target=target), self.peer(client, target) as (sock, stream, process):
                data = b"\0a\n\xff"
                if target:
                    self.authenticate(sock, stream, data)
                else:
                    sock.sendall(data)
                out, err = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, err)
                self.assertEqual(out, data)

    @unittest.skipUnless(shutil.which("curl"), "curl unavailable")
    def test_curl(self):
        def curl(port):
            return ["curl", "-q", "--noproxy", "*", "-fsS", f"http://127.0.0.1:{port}/test"]
        with self.peer(curl) as (sock, stream, process):
            self.authenticate(sock, stream)
            self.assertEqual(stream.readline(), b"GET /test HTTP/1.1\r\n")
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            out, err = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 0, err)
            self.assertEqual(out, b"hello")


if __name__ == "__main__":
    unittest.main()
