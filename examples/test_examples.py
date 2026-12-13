"""Exercise the example executables through real loopback connections."""

import contextlib
import ctypes
import http.client
import json
import shutil
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest


SERVER, CLIENT = map(str, map(Path, sys.argv[1:3]))
HTTP_SERVER = sys.argv[3] if len(sys.argv) > 3 else None
WRAPPER = sys.argv[4] if len(sys.argv) > 4 else None
del sys.argv[1:5]


def current_user():
    if os.name == "nt":
        size = ctypes.c_ulong(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not ctypes.windll.secur32.GetUserNameExW(2, buffer, ctypes.byref(size)):
            raise ctypes.WinError()
        return buffer.value
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name


USER = current_user()


def receive(stream):
    line = stream.readline(65538)
    if not line.endswith(b"\n") or len(line) > 65537:
        raise AssertionError("Invalid protocol line")
    return line[:-1].decode()


AUTH = f"AUTH {USER}\n".encode()


class Examples(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="localauth-examples-")
        self.addCleanup(self.temporary.cleanup)
        name = "challenges space ä"
        self.directory = Path(self.temporary.name) / name
        self.directory.mkdir()

    @contextlib.contextmanager
    def server(self, once=True, timeout=3, executable=SERVER):
        command = [executable, "--allow", USER, "--port", "0", "--directory", str(self.directory),
                   "--timeout", str(timeout)]
        if once:
            command.append("--once")
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, encoding="utf-8", errors="replace")
        try:
            ready = queue.Queue()
            threading.Thread(target=lambda: ready.put(process.stdout.readline()), daemon=True).start()
            line = ready.get(timeout=10)
            if not line.startswith("Listening on 127.0.0.1:"):
                self.fail(f"Server failed to start: {line!r} {process.communicate(timeout=5)!r}")
            port = int(line.rsplit(":", 1)[1])
            yield process, port
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()

    @contextlib.contextmanager
    def connection(self, port):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as peer:
            with peer.makefile("rb") as stream:
                self.assertEqual(receive(stream), "LocalAuth 1.0")
                yield peer, stream

    def finish(self, process, code):
        stdout, stderr = process.communicate(timeout=5)
        self.assertEqual(process.returncode, code, (stdout, stderr))
        self.assertEqual(list(self.directory.iterdir()), [], "Challenge files leaked")
        return stdout, stderr

    def run_client(self, port, *extra, text=""):
        return subprocess.run([CLIENT, "--user", USER, "--port", str(port),
                               "--directory", str(self.directory), "--timeout", "3", *extra],
                              input=text, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)

    def request(self, peer, stream):
        peer.sendall(AUTH)
        return self.challenge(stream)

    def challenge(self, stream):
        line = receive(stream)
        self.assertTrue(line.startswith("CHALLENGE "))
        path = Path(line.removeprefix("CHALLENGE "))
        self.assertEqual(path.parent, self.directory)
        self.assertRegex(path.name, r"^localauth-[0-9a-f]{32}\.challenge$")
        token = path.read_bytes()
        self.assertRegex(token, rb"^[0-9a-f]{64}\n\Z")
        return token

    def assert_closed(self, stream):
        try:
            self.assertEqual(stream.read(1), b"")
        except ConnectionResetError:
            pass

    @unittest.skipUnless(HTTP_SERVER, "HTTP example disabled")
    def test_http_server(self):
        request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        with self.server(once=False, executable=HTTP_SERVER) as (process, port):
            with self.connection(port) as (peer, stream):
                peer.sendall(request)
                self.assert_closed(stream)
            with self.connection(port) as (peer, stream):
                self.request(peer, stream)
                peer.sendall(b"RESPONSE " + b"0" * 64 + b"\n")
                self.assertEqual(receive(stream), "AUTH FAILED")
                self.assert_closed(stream)
            with self.connection(port) as (peer, stream):
                token = self.request(peer, stream)
                # The handshake reader must leave the entire request for cpp-httplib.
                peer.sendall(b"RESPONSE " + token + request)
                self.assertEqual(receive(stream), "AUTH OK")
                self.assertEqual(stream.readline(), b"HTTP/1.1 200 OK\r\n")
                headers = http.client.parse_headers(stream)
                self.assertEqual(headers.get_content_type(), "application/json")
                self.assertEqual(json.loads(stream.read(int(headers["Content-Length"]))),
                                 {"message": "Hello from LocalAuth", "authenticated": True})
            self.assertFalse(list(self.directory.iterdir()))
            self.assertIsNone(process.poll())

    @unittest.skipUnless(HTTP_SERVER, "HTTP example disabled")
    def test_http_idle_timeout_after_authentication(self):
        with self.server(once=False, timeout=1, executable=HTTP_SERVER) as (_, port):
            with self.connection(port) as (peer, stream):
                token = self.request(peer, stream)
                peer.sendall(b"RESPONSE " + token.rstrip(b"\n") + b"\r\n")
                self.assertEqual(receive(stream), "AUTH OK")
                peer.settimeout(3)
                self.assert_closed(stream)

    @unittest.skipUnless(WRAPPER and shutil.which("curl"), "Requires HTTP example, wrapper and curl")
    def test_http_curl(self):
        with self.server(once=False, executable=HTTP_SERVER) as (_, port):
            curl = ["curl", "-q", "--noproxy", "*", "-fsS", f"http://127.0.0.1:{port}/"]
            direct = subprocess.run(curl, capture_output=True, timeout=6)
            self.assertNotEqual(direct.returncode, 0)
            self.assertNotIn(b"authenticated", direct.stdout)
            wrapped = subprocess.run([WRAPPER, "--port", str(port), "--directory", str(self.directory),
                                      "--", *curl], capture_output=True, timeout=6)
            self.assertEqual(wrapped.returncode, 0, wrapped.stderr)
            self.assertEqual(json.loads(wrapped.stdout),
                             {"message": "Hello from LocalAuth", "authenticated": True})

    def test_real_client(self):
        for explicit_trust in (False, True):
            with self.subTest(explicit_trust=explicit_trust), self.server() as (process, port):
                result = self.run_client(port, *(["--trusted-server", USER] if explicit_trust else []),
                                         text="hello\n\n  world  \n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "Authentication succeeded\nhello\n\n  world  \n")
                stdout, _ = self.finish(process, 0)
                self.assertIn("Authenticated", stdout)

    def test_fragmented_request_and_manual_response(self):
        with self.server() as (process, port), self.connection(port) as (peer, stream):
            for byte in AUTH:
                peer.sendall(bytes([byte]))
            response = b"RESPONSE " + self.challenge(stream)
            for start in range(0, len(response), 3):
                peer.sendall(response[start:start + 3])
            self.assertEqual(receive(stream), "AUTH OK")
            peer.sendall(b"one\ntwo\n")
            self.assertEqual(stream.readline(), b"one\n")
            self.assertEqual(stream.readline(), b"two\n")
            peer.shutdown(socket.SHUT_WR)
            self.assert_closed(stream)
            self.finish(process, 0)

    def test_denied_user(self):
        if os.name == "nt":
            # An unresolvable account is also denied without a challenge.
            denied = "localauth-nonexistent-account"
        else:
            denied = "root" if os.geteuid() != 0 else "nobody"
        with self.server() as (process, port), self.connection(port) as (peer, stream):
            peer.sendall(f"AUTH {denied}\n".encode())
            self.assertEqual(receive(stream), "AUTH FAILED")
            self.finish(process, 1)

    def test_bad_requests(self):
        cases = [b"AUTH\n", b"AUTH \n", b"\n", b"auth alice\n", b"AUTH bad\0name\n",
                 b"AUTH bad\rname\n", b"AUTH " + b"x" * 32768 + b"\n",
                 b"RESPONSE bad\n", b"x" * 65537]
        for data in cases:
            with self.subTest(data=data[:80]), self.server() as (process, port):
                with self.connection(port) as (peer, stream):
                    peer.sendall(data)
                    self.assert_closed(stream)
                self.finish(process, 1)

    def test_wrong_token_and_malformed_response(self):
        for token in [b"0" * 64, b"bad", b"g" * 64, b"A" * 64, b"0" * 64 + b" extra"]:
            with self.subTest(token=token), self.server() as (process, port):
                with self.connection(port) as (peer, stream):
                    self.request(peer, stream)
                    peer.sendall(b"RESPONSE " + token + b"\n")
                    self.assertEqual(receive(stream), "AUTH FAILED")
                    self.assert_closed(stream)
                self.finish(process, 1)

    def test_disconnect_cleanup(self):
        with self.server() as (process, port):
            with self.connection(port) as (peer, stream):
                self.request(peer, stream)
                peer.sendall(b"RESPONSE ")
            self.finish(process, 1)

    def test_coalesced_messages(self):
        with self.server() as (process, port), self.connection(port) as (peer, stream):
            peer.sendall(AUTH + b"RESPONSE " + b"0" * 64 + b"\n")
            self.assertTrue(receive(stream).startswith("CHALLENGE "))
            self.assertEqual(receive(stream), "AUTH FAILED")
            self.finish(process, 1)

    def test_crlf_and_line_limit(self):
        with self.server() as (process, port), self.connection(port) as (peer, stream):
            peer.sendall(AUTH[:-1] + b"\r\n")
            token = self.challenge(stream)
            peer.sendall(b"RESPONSE " + token[:-1] + b"\r\n")
            self.assertEqual(receive(stream), "AUTH OK")
            line = b"x" * 65536
            peer.sendall(line + b"\n")
            self.assertEqual(stream.readline(), line + b"\n")
            peer.sendall(line + b"x\n")
            self.assert_closed(stream)
            self.finish(process, 0)

    def test_deadline_is_not_reset_by_partial_input(self):
        with self.server(timeout=1) as (process, port), self.connection(port) as (peer, stream):
            self.request(peer, stream)
            started = time.monotonic()
            for _ in range(3):
                peer.sendall(b" ")
                time.sleep(0.2)
            self.assert_closed(stream)
            self.assertLess(time.monotonic() - started, 2.5)
            self.finish(process, 1)

    def test_server_continues_and_rejects_replay(self):
        with self.server(once=False) as (process, port):
            with self.connection(port) as (peer, stream):
                response = b"RESPONSE " + self.request(peer, stream)
                peer.sendall(response)
                self.assertEqual(receive(stream), "AUTH OK")
            with self.connection(port) as (peer, stream):
                self.request(peer, stream)
                peer.sendall(response)
                self.assertEqual(receive(stream), "AUTH FAILED")
            result = self.run_client(port)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(self.directory.iterdir()), [])
            self.assertIsNone(process.poll())

    def test_client_rejects_wrong_directory_and_owner(self):
        with self.server() as (process, port):
            result = subprocess.run([CLIENT, "--user", USER, "--port", str(port),
                                     "--directory", self.temporary.name], capture_output=True, timeout=8)
            self.assertNotEqual(result.returncode, 0)
            self.finish(process, 1)
        if os.name != "nt":
            other = "root" if os.geteuid() != 0 else "nobody"
            with self.server() as (process, port):
                result = self.run_client(port, "--trusted-server", other)
                self.assertNotEqual(result.returncode, 0)
                self.finish(process, 1)

    def test_client_rejects_invalid_server_messages(self):
        cases = [b"LocalAuth 2.0\n", b"AUTH OK\n", b"LocalAuth 1.0\nAUTH OK\n",
                 b"LocalAuth 1.0\nAUTH FAILED\n", b"LocalAuth 1.0\nCHALLENGE /tmp/x\n",
                 b"x" * 65537]
        for data in cases:
            with self.subTest(data=data[:80]), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(5)
                process = subprocess.Popen([CLIENT, "--user", USER, "--port", str(listener.getsockname()[1]),
                                            "--directory", str(self.directory), "--timeout", "2"],
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    peer, _ = listener.accept()
                    with peer, peer.makefile("rb") as stream:
                        peer.settimeout(5)
                        peer.sendall(data)
                        if data.startswith(b"LocalAuth 1.0\n"):
                            self.assertEqual(stream.readline(), AUTH)
                        self.assert_closed(stream)
                    process.communicate(timeout=5)
                    self.assertNotEqual(process.returncode, 0)
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.communicate()

    def test_invalid_options(self):
        for executable, args in [(SERVER, []), (CLIENT, []), (SERVER, ["--allow", "no-such-localauth-user"]),
                                 (CLIENT, ["--user", USER, "--port", "0"]),
                                 (CLIENT, ["--user", USER, "--timeout", "0"]),
                                 (CLIENT, ["--user", USER, "--trusted-server", "no-such-localauth-user"])]:
            with self.subTest(args=args):
                result = subprocess.run([executable, *args], capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
