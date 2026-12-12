# LocalAuth

C++20 header-only challenge-response authentication using ACL-protected files.
The library has no networking code. Uses SHA-256/HMAC-SHA-256 implemented in the header.

## Example

```cpp
#include "LocalAuth.h"
LocalAuth::AuthServer server;
if (!server.setAllowedUsers({"alice", "bob"})) {
    // Invalid account configuration: the server now denies everyone.
    return;
}
auto challenge = server.createChallenge("alice");
// Send challenge.id(), challenge.filePath(), challenge.nonce() over your transport.
// Client: 
LocalAuth::AuthClient client;
// Required when the server runs under a different OS account:
if (!client.setTrustedServer("server-account")) return;
// Obtain this account name from trusted configuration, not the network.
auto response = client.createResponse(challenge.id(), challenge.filePath(), challenge.nonce());
// Send response.digest() back over your transport.
auto result = server.verifyResponse(challenge.id(), response.digest());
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

The `crypto`, `authentication`, `hardening`, and `lifecycle` suites run on all
three platforms, including in release builds. They cover crypto padding/block
boundaries, malformed files and responses, restrictive ACLs, trusted ownership,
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

The optional C++ examples authenticate over TCP on `127.0.0.1`. The server
handles one connection at a time, with one authentication attempt per connection.
They use [nlohmann/json](https://github.com/nlohmann/json) 3.12 or newer. Meson
uses an installed copy or downloads the pinned, checksum-verified 3.12.0 release.
This dependency is only needed when examples are enabled; the library remains
header-only and does not depend on JSON or sockets.

```sh
meson setup build -Dexamples=true
# For an existing build: meson configure build -Dexamples=true
meson compile -C build
meson test -C build --print-errorlogs
```

If downloading dependencies is undesirable, install nlohmann/json first and
configure with `--wrap-mode=nodownload`. When both `tests` and `examples` are
enabled, Python 3 is required for the integration tests.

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

Both programs accept `--port PORT` (default 4242), `--timeout SECONDS` (default
10, range 1–300), and `--directory PATH`. The directory must already exist; when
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

### JSON-lines protocol (version 1)

Each message is one UTF-8 JSON object followed by LF. CRLF is also accepted.
Strings use JSON escaping, including paths containing spaces or backslashes.
The following illustrates the exchange; the abbreviated hex values must be
replaced with full-length values on the wire:

```json
{"type":"request","version":1,"user":"alice"}
{"type":"challenge","id":"…","nonce":"…","path":"/tmp/localauth-….challenge"}
{"type":"response","digest":"…"}
{"type":"result","ok":true}
```

- The client sends `request`; the server sends `challenge` or an early
  `{"type":"result","ok":false}` if it cannot issue a challenge.
- After a challenge, the client sends `response`; the server verifies it, sends
  `result`, and closes on failure. Only the digest comes back and the server
  keeps the challenge ID in that connection's state. Successful identity comes
  from `AuthResult::userName()`.
- IDs contain exactly 32 lowercase ASCII hex characters. Nonces and digests
  contain exactly 64. Account names and paths are nonempty UTF-8 strings of at
  most 32,767 bytes with no embedded NULs. `version` must be the integer 1 and
  `ok` must be a JSON boolean.
- Lines are limited to 65,536 bytes excluding LF, including JSON escaping and
  any CR. Fields must match the message exactly. Duplicate keys, nested values,
  unknown fields, malformed JSON, and unexpected message types are rejected.
  Raw NUL bytes and unterminated lines are invalid.
- One deadline covers the whole handshake (including connect on the client).
  Partial reads or writes never reset it. Protocol errors and timeouts close
  the connection; disconnects and failures cancel pending challenges. Invalid
  digests consume the challenge. Detailed failures are logged locally.
- After success, the server echoes plain LF-terminated lines up to 65,536
  bytes excluding LF. It waits indefinitely for input. Each server write
  and each client send/receive round trip gets a fresh timeout.

The examples do not establish encryption or mutual authentication, identify the peer
process's UID/SID, or prevent active relay attacks. The sequential server is an
educational example, not a concurrent service. Forcefully stopping it during a
handshake can leave an orphan challenge file, as described below.

The `examples` integration suite exercises the actual executables, fragmented
messages, independent HMAC verification, failure handling, malformed JSON,
replay rejection, deadlines, and challenge cleanup. CI enables it on Linux,
macOS, and Windows.

## Hardening behavior

- File ownership, type, length, link count, and ACL are checked on the opened
  handle before reading. Only the generated restrictive ACL shape is accepted;
  broader or merely equivalent custom ACLs are intentionally rejected. The file
  name must match the challenge ID.
- Windows files use a protected DACL to exclude inherited permissions. macOS
  grants the reader data and ACL-read access. Linux ACL xattrs use explicit
  little-endian encoding without a libacl dependency.
- Scope guards close native handles and free ACL allocations on early returns
  and exceptions. Secret buffers, HMAC pads, and SHA working buffers use secure
  erase on destruction (`SecureZeroMemory`, `memset_s`, or `explicit_bzero`).
- `AuthChallenge::systemError()` preserves filesystem/creation error details;
  `errorString()` includes that diagnostic. Creation retries only filename
  collisions. Failed registration removes the newly created file.

## Security / limitations

- This authenticates the ability to read a user-restricted file, **not the peer process's UID/SID**.
- The caller must bind the challenge to the initiating TCP connection. HMAC does **not** encrypt or authenticate subsequent traffic, nor prevent active relay attacks.
- The client must trust the server and its configured challenge directory. A malicious server could trick a client into HMAC-signing an attacker-chosen secret; this protocol is not mutual authentication.
- Linux requires a filesystem supporting `system.posix_acl_access`; macOS requires extended ACL support. Some mount options and filesystem types will fail.
- `C:\Windows\Temp` may not permit unprivileged file creation on every installation. Directory paths are configurable.
- The directory must be reachable by the target user; the server must be able to create files there. Other principals with elevated privileges may still read files.
- Configure a directory and parent directories that untrusted principals cannot rename or replace. Canonical path checks do not pin parent directory handles. On POSIX, use a server-owned directory or an appropriate sticky directory. File ownership/ACL checks cannot distinguish a malicious process running as the trusted owner, and do not provide mutual authentication.
- The file remains on disk until verified, canceled, expired (on a server operation), or the server object is destroyed. A crash can leave orphan files.
- Secure erase covers owned buffers; it does not guarantee removal of register spills, OS copies, swap, crash dumps, or data remaining on storage.
- Linux tests have been run locally; Windows and macOS require native validation
  through the included CI workflow or a local build on those systems.
