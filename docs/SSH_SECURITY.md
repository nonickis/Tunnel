# SSH security

## Host keys

Host-key verification cannot be disabled by the UI.  The connection layer stores
only the key type and `SHA256:` fingerprint in each server's
`known_hosts.json`.

* First connection: `HostKeyUnknown` is raised.  The user must explicitly
  confirm the fingerprint (TOFU); only then is it saved.
* Known key: the fingerprint must match exactly.
* Changed key: `HostKeyChanged` is raised and no authentication is attempted.
  Replacing it requires an explicit warning/confirmation in the UI.

Paramiko's low-level transport obtains and verifies the key before password or
public-key authentication.

## Credentials

Passwords, private keys and passphrases live in the OS-protected secret store,
under the server's `credential_ref`.  The registry JSON contains only
`auth_method` and `credential_ref`.  `SSHCredentials.__repr__` never prints
secret material.  Exceptions and operation errors are sanitised before storage
or display.

## Commands

Discovery and agent commands are fixed strings built from validated profile
fields.  Values that could be user-controlled are passed through
`shlex.quote`; no user text is concatenated into an unquoted shell fragment.
There is no arbitrary command endpoint in the HTTP agent design.

## Limits

* connect and command timeouts are configurable;
* stdout/stderr are bounded (`max_output_bytes`, default 512 KiB);
* sockets/channels are closed on error and disconnect;
* output is decoded with replacement to avoid a Unicode error hiding a failure.

## Tests

`tests/test_paramiko_local_ssh.py` starts an in-process Paramiko SSH server and
tests password auth, public-key auth, wrong password, command timeout and the
DNS/TCP/banner/auth/command diagnostics without touching an external host.
`tests/test_server_ssh.py` tests TOFU, mismatch, reconnect, bounds and transfer
through a deterministic transport.  The real SFTP path was found to use the
wrong Paramiko entry point and was corrected to `open_sftp_client()`; SFTP is
still exercised with the deterministic transport because the in-process server
does not implement the SFTP subsystem.  None of these is a production VPS
acceptance test.

## Android

The common interface is `cfpicker.servers.ssh.SSHTransport`.  The application
uses `ParamikoSSHTransport`; Android `buildozer.spec` now declares Paramiko and
cryptography, and CI checks the declaration and APK contents.  The APK was not
built on this Windows host and no Android runtime was available, so ABI
compatibility remains unverified until a Linux/Buildozer build and device smoke
test.  If the packages are absent at runtime, the adapter reports an explicit
installation error rather than silently falling back to an insecure placeholder.
See `android/README.md` and `docs/AGENT_INSTALLATION.md`.
