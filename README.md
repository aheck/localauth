# LocalAuth

C++20 header-only challenge-response authentication using ACL-protected files.
The library has no networking code. Each protected file contains a single-use random token.

## Example

```cpp
#include "LocalAuth.h"
LocalAuth::AuthServer server;
if (!server.setAllowedUsers({"alice", "bob"})) {
    // Invalid account configuration: the server now denies everyone.
    return;
}
auto challenge = server.createChallenge("alice");
if (!challenge) return;
// Keep challenge.id() with this connection and send only challenge.filePath().
// Client
LocalAuth::AuthClient client;
// Required when the server runs under a different OS account:
if (!client.setTrustedServer("server-account")) return;
// Obtain this account name from trusted configuration, not the network.
auto response = client.createResponse(challenge.filePath());
if (!response) return;
// Send response.token() back over your transport.
auto result = server.verifyResponse(challenge.id(), response.token());
```

Configure both sides with `setChallengeDirectory(path)`; defaults are `/tmp` on Linux/macOS and the Windows directory's `Temp` child on Windows.
`allowAllUsers()` is the default; `setAllowedUsers({})` denies everyone.
`setAllowedUsers` resolves names to UIDs/SIDs immediately and returns `false` if
any name cannot be resolved, leaving an empty allowlist. Aliases resolve to the
same identity. Account names containing NULs are rejected. Reconfigure after
account changes; IDs may be reused by the OS after account deletion.

Clients trust their own effective UID/process SID by default. For a server under
a different account, call `setTrustedServer(name)` using trusted application
configuration. Failure clears the trusted identity and prevents responses.
Client configuration must be completed before concurrent calls to `createResponse`.
Server operations are serialized internally; changing the allowlist affects new
challenges, while already issued challenges remain valid until consumed or expired.

## Using the LocalAuth 1.0 state machines

Include `LocalAuthProtocol.h` alongside `LocalAuth.h` to use the same handshake
as the examples with your own transport. Each session belongs to one connection.
It accepts one complete line per call and returns an owned string you can queue
for writing. There are no socket, event loop or command-line dependencies.

### Server

Configure an `AuthServer` once and keep it alive for all its sessions. Create
a `ServerSession` when you accept a connection and send the greeting immediately.
This sketch uses your transport's `sendLine` and `readLine` functions.

```cpp
#include "LocalAuthProtocol.h"

LocalAuth::ServerSession session(server);
sendLine(session.greeting());
while (!session.finished()) {
    sendLine(session.receive(readLine()));
}
if (session.authenticated()) {
    startApplication(session.userName());
} else {
    closeAfterWrites();
}
```

The server returns a line for every valid step, including the final `AUTH OK` or
`AUTH FAILED`. Queue that line before switching protocols or closing. The verified
identity is available through `userName()` after success. Keep `errorString()`
local. Destroying a session cancels its pending challenge.

### Client

A `ClientSession` takes a snapshot of the configured `AuthClient`. Set the
trusted server and challenge directory locally before constructing it.
The client waits for the greeting and sends a line only when `receive()`
returns a value.

```cpp
LocalAuth::ClientSession session(client, "alice");
while (!session.finished()) {
    if (auto reply = session.receive(readLine())) {
        sendLine(*reply);
    }
}
if (session.authenticated()) startApplication();
else closeConnection();
```

### Event-driven transports

Keep the session with the connection. For each complete handshake line,
run one loop iteration from the corresponding example. Serialize calls per
session. The methods do no network I/O, but account lookup and protected-file
operations are synchronous and may need a worker thread.

- Strip LF before calling `receive()`. A trailing CR is accepted. Append LF
  to each outgoing line. Limit input while buffering to
  `LocalAuth::Protocol::maximumLine` bytes before LF.
- Stop feeding lines as soon as `finished()` is true. On success, preserve
  any remaining bytes for the application, including data received with `AUTH OK`.
- Enforce a handshake deadline in the transport. On timeout, disconnect or
  exception, close the connection and destroy the session. Malformed commands
  and unreadable challenges throw. An ordinary denial ends both sessions
  with `authenticated()` false. Calling `receive()` after completion throws
  `std::logic_error`.
- Treat the response line as a credential. Do not log it.

## Build

Install Meson 1.1 or newer, Ninja, and a C++20 compiler (GCC, Clang/Apple
Clang, or MSVC with the Windows SDK). From the repository root:

```sh
meson setup build
meson compile -C build
meson test -C build --print-errorlogs
```

On Windows, use a Visual Studio developer shell, or use
`meson setup build --vsenv` to activate the installed Visual Studio environment.
Meson supplies the include path, thread dependency, and Windows `bcrypt` and
`advapi32` libraries. macOS uses the SDK's ACL/membership APIs; Linux does not
require libacl.

The `crypto`, `authentication`, `protocol`, `hardening`, and `lifecycle` suites run on all
three platforms, including in release builds. They cover token encoding and secure
erasure, malformed files and responses, restrictive ACLs, trusted ownership,
replay, expiration, cleanup, and concurrent authentication. POSIX tests also
reject symlinks and FIFOs; all platforms reject hard links and directories.
Tests require a temporary filesystem with ACL and hard-link support.

The `cross-account` suite runs on Linux/macOS as root, then drops a child process
to `nobody`. It tests allowed reads, OS denial for an unrelated challenge,
untrusted ownership, and full challenge/response verification. Ordinary Meson
runs skip this suite with exit code 77 when privileges are unavailable. CI runs
it separately with `sudo ./build/localauth-tests cross-account`. Windows currently
skips this suite; its other suites exercise DACL validation under the current
account. Native Windows/macOS results must be verified by CI.

For use as a Meson subproject, configure with `-Dlocalauth:tests=false` and use
`dependency('localauth', fallback: ['localauth', 'localauth_dep'])` in the parent
project. The consuming project must also enable C++20.

## Server and client examples

The optional C++ examples authenticate over TCP on `127.0.0.1`. The echo server
handles one connection at a time, with one authentication attempt per connection.
The echo examples require no additional C++ libraries. Integration tests use Python 3.

```sh
meson setup build -Dexamples=true
# For an existing build: meson configure build -Dexamples=true
meson compile -C build
meson test -C build --print-errorlogs
```

For a same-account demonstration on Linux/macOS, run these commands from the
repository root in the first terminal:

```sh
mkdir demo-challenges
./build/examples/localauth-server --allow "$(id -un)" --directory ./demo-challenges
```

In a second terminal, also from the repository root:

```sh
./build/examples/localauth-client --user "$(id -un)" --directory ./demo-challenges
```

On Windows, build in a Visual Studio developer shell (or use `meson setup build
--vsenv -Dexamples=true`). The equivalent commands in two PowerShell terminals
are:

```powershell
# First terminal, from the repository root:
New-Item -ItemType Directory demo-challenges
.\build\examples\localauth-server.exe --allow (whoami) --directory .\demo-challenges

# Second terminal, from the repository root:
.\build\examples\localauth-client.exe --user (whoami) --directory .\demo-challenges
```

After the client prints `Authentication succeeded`, type a line and press Enter
to see the server echo it back. Blank lines work too. End input with Ctrl+D
on an empty line on Unix or Ctrl+Z followed by Enter on Windows. The client
also accepts piped input. The server waits for the session to end before
accepting another connection. Stop it with Ctrl+C when idle. `--once` exits
after one session or failed attempt, returning 0 for successful authentication
and 1 for failure.

Both programs accept `--port PORT` (default 4242), `--timeout SECONDS` (1–300),
and `--directory PATH`. The server defaults to 300 seconds for manual login and
the client defaults to 10 seconds. The directory must already exist. When
omitted, the library's platform default applies. The server also accepts port 0
to select a free port and prints the chosen port. `--allow USER` is required and
can be repeated. Run either program with `--help` for its usage.

For different OS accounts, start the server with `--allow CLIENT_ACCOUNT` and
run the client under that account with `--user CLIENT_ACCOUNT --trusted-server
SERVER_ACCOUNT`. Both sides must configure the same challenge directory. The
server must be able to create files there, and the client account must be able
to traverse the directory and its parents. Use a server-owned directory whose
parents cannot be replaced by untrusted users (or an appropriate sticky
directory on POSIX); the same-account demo directory may need traversal
permissions adjusted by its owner. The client otherwise trusts its own OS
identity. Never obtain `--trusted-server` or `--directory` from the connection.

### Run an unmodified client on Linux

With examples enabled, Meson builds `localauth-connect` and
`liblocalauth-connect.so`. Keep them together in a trusted directory whose
path contains no spaces or colons. Start the echo server from the demo above.
In a second terminal run

```sh
./build/examples/localauth-connect --directory ./demo-challenges -- nc 127.0.0.1 4242
```

Type a line and press Enter to see it echoed. The wrapper handles the
LocalAuth greeting and response before netcat receives control of the stream.

- Only IPv4 TCP connections to `127.0.0.1` on the selected port (default 4242)
  are wrapped. Use the numeric address since `localhost` may resolve to IPv6.
- The wrapper defaults to the effective user's account, trusting that same
  account as server, with directory `/tmp` and a 10-second timeout. Set
  `--user`, `--trusted-server`, `--directory` or `--timeout` before `--` as needed.
- The launcher uses `LD_PRELOAD` to intercept libc `connect()` in the program
  and descendants that inherit its environment. There is no proxy listener.
  Each matching call waits synchronously for authentication, even on a
  nonblocking socket. This can stall an event loop until the timeout.
- Use only with trusted, dynamically linked programs. Static binaries,
  direct system calls, secure execution and programs that clear the environment
  can bypass the wrapper. Always require authentication on the server.
  The wrapper does not encrypt traffic or prevent relaying.

### Run an unmodified server on Linux

`localauth-accept` runs an existing server with LocalAuth on incoming TCP
connections across all its listening ports. For example, serve a dedicated
directory with Python's HTTP server.

```sh
mkdir -p demo-public
echo 'Hello from Python' > demo-public/index.html
./build/examples/localauth-accept --allow "$(id -un)" -- \
    python3 -m http.server 8080 --bind 127.0.0.1 --directory demo-public
```

In a second terminal, run the matching client wrapper.

```sh
./build/examples/localauth-connect --port 8080 -- \
    curl --noproxy '*' -fsS http://127.0.0.1:8080/
```

With a compatible server, the client prints `Hello from Python`. Verify
that a plain connection receives `LocalAuth 1.0` and that unwrapped curl
cannot retrieve the page before relying on the integration.

- The server chooses its listening ports. The wrapper requires at least one
  `--allow USER` and accepts repeated entries. Use `--timeout 300` for manual
  testing. The default is 10 seconds. Keep the challenge directory outside
  the served directory. Set `--directory` on both wrappers to change it.
- `liblocalauth-accept.so` intercepts libc `accept()` and `accept4()` through
  `LD_PRELOAD`. The library must be beside the launcher in a trusted directory.
  The wrapped process and children inheriting its environment authenticate
  each connection before the application receives the descriptor. The
  application receives the authenticated stream without a username or token.
- Both TCP endpoints must be loopback addresses (IPv4, IPv6 or IPv4-mapped
  IPv6). The hook rejects other TCP connections, even on wildcard listeners.
  Bind the server explicitly to loopback. Outgoing connections, Unix sockets
  and already connected descriptors are unaffected.
- Authentication blocks the accepting thread even on nonblocking listeners.
  The wrapper closes failed connections and returns `ECONNABORTED`. Use a
  server that retries transient accept errors. Slow peers can delay others.
- **This wrapper cannot enforce authentication for arbitrary programs.**
  Static executables, direct system calls, io_uring, secure execution, or a
  loader that ignores the preload can leave a server unprotected. Use native
  `ServerSession` integration when authentication must be enforced. Do not
  wrap a server that already speaks LocalAuth.

### LocalAuth-protected HTTP server

[http_server.cpp](examples/http_server.cpp) uses cpp-httplib's
`set_accept_handler` to authenticate each TCP connection before HTTP parsing.
After `AUTH OK`, cpp-httplib handles routing, HTTP responses and keep-alive on
that same connection. No separate HTTP port is exposed.

Enable `http_example` to build the HTTP server alongside the other examples.
Meson uses an installed cpp-httplib 0.70.0 or newer when available. Otherwise
it downloads the checksum-pinned 0.70.0 source archive.

```sh
meson setup build-http -Dhttp_example=true
meson compile -C build-http
./build-http/examples/localauth-http-server --allow "$(id -un)"
```

In another Linux terminal, use the wrapper to authenticate curl.

```sh
./build-http/examples/localauth-connect --port 8080 -- \
    curl --noproxy '*' -fsS http://127.0.0.1:8080/
```

`GET /` returns HTTP 200 with `Content-Type: application/json` and this body.

```json
{"message":"Hello from LocalAuth","authenticated":true}
```

Plain curl cannot complete the handshake. A rejected connection closes before
HTTP begins, so there is no HTTP 401 response. The server binds to `127.0.0.1`
and defaults to port 8080. Use `--port` and `--directory` on both programs
to override these settings. Repeat `--allow` for additional accounts.

For a manual HTTP request, use `nc -C 127.0.0.1 8080` with OpenBSD netcat.
Its `-C` option sends the CRLF line endings required by the HTTP parser.
Complete the LocalAuth exchange as shown below. Wait for `AUTH OK`, then
type these lines and press Enter again after the last header to send a blank line.

```http
GET / HTTP/1.1
Host: 127.0.0.1:8080
Connection: close

```

The HTTP server defaults to `--timeout 300`. The handshake deadline starts
when you connect. Once authenticated, the same setting controls the idle
wait for a request and the read timeout while receiving it. The accept hook
runs synchronously, so a slow handshake delays new connections. For automated
clients, use a shorter timeout such as `--timeout 10`. Authentication applies
to the whole connection, so avoid sharing it across users.

### Manual login with netcat

Start the server from the repository root and leave netcat connected while reading the file.
The five-minute default starts when netcat connects. A timeout deletes the file.

```sh
mkdir -p demo-challenges
./build/examples/localauth-server --allow "$(id -un)" --directory ./demo-challenges
```

In another terminal run `nc 127.0.0.1 4242`. Wait for the greeting, then type
`AUTH` followed by a space and your account name. In this example Alice
types the lines marked C and the server sends the lines marked S. Omit the
labels when typing.

```text
S: LocalAuth 1.0
C: AUTH alice
S: CHALLENGE /home/alice/demo-challenges/localauth-0123456789abcdef0123456789abcdef.challenge
C: RESPONSE <paste the 64 characters from the file here>
S: AUTH OK
C: hello
S: hello
```

For this same-account demo, use a third terminal to read the file with
`cat -- "/path/to/the/file"` after checking it belongs to your own test server
in the expected directory. Copy only its contents after `RESPONSE `. Never
execute text supplied by a peer. Manual login bypasses the C++ client's
ownership and ACL checks. Use it only with a trusted test server.

### LocalAuth 1.0 wire protocol

This replaces the previous JSON and HMAC exchange. Upgrade both ends together.
The C++ client now calls `createResponse(path)` and sends `response.token()`.

- The server sends exactly `LocalAuth 1.0` first. The client checks the greeting
  before sending `AUTH <user>`.
- The server sends `CHALLENGE <path>` or denies access with `AUTH FAILED`. The server
  keeps the challenge ID on the connection that requested it.
- The file contains 32 random bytes encoded as 64 lowercase hexadecimal
  characters followed by LF. The client sends `RESPONSE <token>`. The server
  replies `AUTH OK` on success or `AUTH FAILED` on failure and closes failed sessions.
- Commands are case-sensitive and end in LF or CRLF. The argument is everything
  after the first space. Account names and paths use UTF-8, occupy 1 to 32,767
  bytes and cannot contain ASCII control characters. Spaces need no escaping.
  Lines are limited to 65,536 bytes excluding LF.
- One deadline covers the whole handshake (including connect on the client).
  Partial reads or writes never reset it. Protocol errors and timeouts close
  the connection; disconnects and failures cancel pending challenges. Invalid
  tokens consume the challenge. Detailed failures are logged locally.
- After success, the server echoes plain LF-terminated lines up to 65,536
  bytes excluding LF. It waits indefinitely for input. Each server write
  and each client send/receive round trip gets a fresh timeout.

The examples do not establish encryption or mutual authentication, identify the peer
process's UID/SID, or prevent active relay attacks. The sequential server is an
educational example, not a concurrent service. Forcefully stopping it during a
handshake can leave an orphan challenge file, as described below.

The `examples` integration suite exercises the actual executables, fragmented
messages, manual token responses, failure handling, malformed commands,
replay rejection, deadlines, and challenge cleanup. CI enables it on Linux,
macOS, and Windows.

## Hardening behavior

- File ownership, type, length, link count, and ACL are checked on the opened
  handle before reading. Only the generated restrictive ACL shape is accepted;
  broader or merely equivalent custom ACLs are intentionally rejected. The file
  name must match `localauth-<32 lowercase hex digits>.challenge`.
- Windows files use a protected DACL to exclude inherited permissions. macOS
  grants the reader data and ACL-read access. Linux ACL xattrs use explicit
  little-endian encoding without a libacl dependency.
- Scope guards close native handles and free ACL allocations on early returns
  and exceptions. Fixed-size secret buffers use secure
  erase on destruction (`SecureZeroMemory`, `memset_s`, or `explicit_bzero`).
- `AuthChallenge::systemError()` preserves filesystem/creation error details;
  `errorString()` includes that diagnostic. Creation retries only filename
  collisions. Failed registration removes the newly created file.

## Security / limitations

- This authenticates the ability to read a user-restricted file, **not the peer process's UID/SID**.
- Bind each challenge to the initiating connection. The file contains a bearer
  token sent in cleartext by the examples. Anyone who obtains a live token can
  present it on the corresponding connection. Keep tokens out of logs.
- The client must trust the server and its configured challenge directory.
  A malicious listener can relay a live challenge and response. The protocol
  provides no encryption, mutual authentication or protection for later traffic.
- Linux requires a filesystem supporting `system.posix_acl_access`; macOS requires extended ACL support. Some mount options and filesystem types will fail.
- `C:\Windows\Temp` may not permit unprivileged file creation on every installation. Directory paths are configurable.
- The directory must be reachable by the target user; the server must be able to create files there. Other principals with elevated privileges may still read files.
- Configure a directory and parent directories that untrusted principals cannot rename or replace. Canonical path checks do not pin parent directory handles. On POSIX, use a server-owned directory or an appropriate sticky directory. File ownership/ACL checks cannot distinguish a malicious process running as the trusted owner, and do not provide mutual authentication.
- The file remains on disk until verified, canceled, expired (on a server operation), or the server object is destroyed. A crash can leave orphan files.
- Secure erase excludes response strings and transport buffers; it does not guarantee removal of register spills, OS copies, swap, crash dumps, or data remaining on storage.
- Linux tests have been run locally; Windows and macOS require native validation
  through the included CI workflow or a local build on those systems.
