# Upgrading kxprovd on a host

## Check the config before the restart

`kxprovd --check-config` loads the config exactly as a start would and says whether it
loads. It reads files and does nothing else: it makes no directory, binds no socket and
opens no device. Run it with the new binary, before the service is restarted.

1. Install the new binary. Do not restart the service.
2. Run the check as the user the service runs as, and tell it what the service is told:
   - The config file is the one named by `KXPROV_DAEMON_CONFIG`, or
     `/etc/kx-provision/kxprovd.json` if that variable is not set. If the service gets
     the variable from its `EnvironmentFile`, give the check the same value.
   - Pass the same `--config <path>` that the unit's `ExecStart` passes.
3. Read the result.
   - Exit status 0 and `config ok: <path>`: the config loads. Check that the path is
     the one you meant.
   - Exit status 1 and one line on stderr: it does not load. The line names the file
     and the rule it breaks. It never shows what a secret file holds.
   - `password differs from what a version that trimmed it loaded: yes`: see the next
     section. Do not restart until this is settled.
4. Restart the service.

## The password file, from the version with #148 on

The password file holds the password and at most one line end. Versions before #148
trimmed the file. This one takes off only that line end.

- A tab, a second line end or anything else that is not printable ASCII stops the
  daemon at startup. Nothing is sent to the unit.
- A space at either edge of the password used to be taken off. It is now part of the
  password and is sent. If the file has one that the password does not, every sign-on
  sends a wrong password to the unit.

The check's last line says which case the file is in, without showing any of it:

- `no`: this version loads the same password the old one did.
- `yes`: the file has a space at an edge of the password. Unless the password really
  has that space, remove it from the file.

Fix the file on the host. Do not copy it anywhere, and do not print what it holds.

## Exit statuses

| Status | Meaning |
|---|---|
| 0 | `--check-config`: the config loads |
| 1 | `--check-config`: it does not; or a start failed for a reason other than the config |
| 2 | An argument the daemon does not know, or `--config` without a path |
| 78 | A start refused its config. `kxprovd.service` does not restart on this status (`RestartPreventExitStatus=78`): starting again cannot change what the files hold |

## `--config`

The daemon does not take the location of its config from `--config`. It reads the path
in `KXPROV_DAEMON_CONFIG`, or the default. The unit file passes the default path, so the
two agree. If `--config` names another file, a start prints a warning and reads the file
it always read, and `--check-config` fails. Whether `--config` should be honoured is
#151.
