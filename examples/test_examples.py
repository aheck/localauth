"""Exercise the example executables through real loopback connections."""

import contextlib
import ctypes
import hashlib
import hmac
import json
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
del sys.argv[1:3]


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


def encode(message):
    return (json.dumps(message, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def receive(stream):
    line = stream.readline(65538)
    if not line.endswith(b"\n") or len(line) > 65537:
        raise AssertionError(f"Invalid JSON line: {line[:100]!r}")
    return json.loads(line)


class Examples(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="localauth-examples-")
        self.addCleanup(self.temporary.cleanup)
        # Exercise JSON escaping and native UTF-8 path conversion on each OS.
        name = "challenges space ä" if os.name == "nt" else 'challenges space ä "\\\n'
        self.directory = Path(self.temporary.name) / name
        self.directory.mkdir()

    @contextlib.contextmanager
    def server(self, once=True, timeout=3):
        command = [SERVER, "--allow", USER, "--port", "0", "--directory", str(self.directory),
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
        peer.sendall(encode({"type": "request", "version": 1, "user": USER}))
        challenge = receive(stream)
        self.assertEqual(challenge["type"], "challenge")
        self.assertEqual(len(challenge["id"]), 32)
        self.assertEqual(len(challenge["nonce"]), 64)
        self.assertTrue(Path(challenge["path"]).is_file())
        return challenge

    def assert_closed(self, stream):
        try:
            self.assertEqual(stream.read(1), b"")
        except ConnectionResetError:
            pass

    def test_real_client(self):
        for explicit_trust in (False, True):
            with self.subTest(explicit_trust=explicit_trust), self.server() as (process, port):
                result = self.run_client(port, *(["--trusted-server", USER] if explicit_trust else []),
                                         text="hello\n\n  world  \n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "Authentication succeeded\nhello\n\n  world  \n")
                stdout, _ = self.finish(process, 0)
                self.assertIn("Authenticated", stdout)

    def test_fragmented_request_and_independent_hmac(self):
        with self.server() as (process, port), self.connection(port) as (peer, stream):
            request = encode({"type": "request", "version": 1, "user": USER})
            for byte in request:
                peer.sendall(bytes([byte]))
            challenge = receive(stream)
            secret = Path(challenge["path"]).read_bytes()
            message = f'LocalAuth/v1:{challenge["id"]}:{challenge["nonce"]}'.encode()
            digest = hmac.new(secret, message, hashlib.sha256).hexdigest()
            response = encode({"type": "response", "digest": digest})
            for start in range(0, len(response), 3):
                peer.sendall(response[start:start + 3])
            self.assertEqual(receive(stream), {"type": "result", "ok": True})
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
            peer.sendall(encode({"type": "request", "version": 1, "user": denied}))
            self.assertEqual(receive(stream), {"type": "result", "ok": False})
            self.finish(process, 1)

    def test_bad_requests(self):
        valid = {"type": "request", "version": 1, "user": USER}
        cases = [b"not json\n", b"[]\n", b"\n", b'{"type":"request","type":"request"}\n',
                 encode({**valid, "version": 2}), encode({**valid, "version": True}),
                 encode({**valid, "version": 1.0}), encode({**valid, "extra": 1}),
                 encode({**valid, "user": "bad\0name"}), encode({**valid, "user": 123}),
                 encode({**valid, "user": "x" * 32768}),
                 b'{"type":"request","version":1,"user":"\xff"}\n',
                 b'{"x":' + b"[" * 1000 + b"0" + b"]" * 1000 + b"}\n",
                 encode({"type": "response", "digest": "0" * 64}),
                 encode(valid).rstrip(b"\n") + b"\0garbage\n", b"x" * 65537]
        for data in cases:
            with self.subTest(data=data[:80]), self.server() as (process, port):
                with self.connection(port) as (peer, stream):
                    peer.sendall(data)
                    self.assert_closed(stream)
                self.finish(process, 1)

    def test_wrong_digest_and_malformed_response(self):
        cases = [({"type": "response", "digest": "0" * 64}, False),
                 ({"type": "response", "digest": "bad"}, None),
                 ({"type": "response", "digest": "g" * 64}, None),
                 ({"type": "response", "digest": "0" * 64, "id": "0" * 32}, None),
                 ({"type": "request", "version": 1, "user": USER}, None)]
        for response, result in cases:
            with self.subTest(response=response), self.server() as (process, port):
                with self.connection(port) as (peer, stream):
                    self.request(peer, stream)
                    peer.sendall(encode(response))
                    if result is not None:
                        self.assertEqual(receive(stream), {"type": "result", "ok": result})
                    self.assert_closed(stream)
                self.finish(process, 1)

    def test_disconnect_cleanup(self):
        with self.server() as (process, port):
            with self.connection(port) as (peer, stream):
                self.request(peer, stream)
                peer.sendall(b'{"type":"response"')
            self.finish(process, 1)

    def test_coalesced_messages(self):
        with self.server() as (process, port), self.connection(port) as (peer, stream):
            peer.sendall(encode({"type": "request", "version": 1, "user": USER}) +
                         encode({"type": "response", "digest": "0" * 64}))
            self.assertEqual(receive(stream)["type"], "challenge")
            self.assertEqual(receive(stream), {"type": "result", "ok": False})
            self.finish(process, 1)

    def test_line_limit_and_crlf(self):
        request = encode({"type": "request", "version": 1, "user": USER}).rstrip(b"\n")
        for length, ending in [(65536, b"\n"), (65537, b"\n"), (len(request), b"\r\n")]:
            with self.subTest(length=length, ending=ending), self.server() as (process, port):
                with self.connection(port) as (peer, stream):
                    peer.sendall(request + b" " * (length - len(request)) + ending)
                    if length <= 65536:
                        self.assertEqual(receive(stream)["type"], "challenge")
                        peer.sendall(encode({"type": "response", "digest": "0" * 64}))
                        self.assertFalse(receive(stream)["ok"])
                    self.assert_closed(stream)
                self.finish(process, 1)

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
                challenge = self.request(peer, stream)
                secret = Path(challenge["path"]).read_bytes()
                digest = hmac.new(secret, f'LocalAuth/v1:{challenge["id"]}:{challenge["nonce"]}'.encode(),
                                  hashlib.sha256).hexdigest()
                peer.sendall(encode({"type": "response", "digest": digest}))
                self.assertTrue(receive(stream)["ok"])
            with self.connection(port) as (peer, stream):
                self.request(peer, stream)
                peer.sendall(encode({"type": "response", "digest": digest}))
                self.assertFalse(receive(stream)["ok"])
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
        cases = [encode({"type": "result", "ok": True}),
                 encode({"type": "result", "ok": "false"}),
                 encode({"type": "result", "ok": False}),
                 encode({"type": "challenge", "id": "bad", "nonce": "0" * 64, "path": "/tmp/x"}),
                 b"x" * 65537, b'{"type":"result","ok":false,"ok":true}\n']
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
                        self.assertEqual(receive(stream)["type"], "request")
                        peer.sendall(data)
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
