# sudovet

Static review of sudoers files. It reads `/etc/sudoers` and `/etc/sudoers.d/*`
without running `visudo` and points at the grants that turn into a root
shell: `NOPASSWD: ALL`, wildcard commands, shells and editors allowed through
sudo, `sudoedit` without a file limit, and risky `Defaults` settings.

Standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `nopasswd-all` | high | A rule grants `NOPASSWD: ALL`. |
| `sudoedit-unrestricted` | high | `sudoedit` is allowed without a specific file list. |
| `wildcard-command` | high | An allowed command contains `*` or `?`. |
| `shell-escape` | high | A shell, editor, pager, interpreter or similar program is allowed: it can run any command or read any file. |
| `nopasswd-broad` | medium | `NOPASSWD` on a shell or a wildcard command. |
| `chmod-chown-wildcard` | medium | `chmod`, `chown`, `chgrp` or `setfacl` with a wildcard path. |
| `defaults-env-reset-off` | medium | `Defaults env_reset=off` (or `!env_reset`). |
| `defaults-requiretty-off` | low | `Defaults requiretty=off` or `!requiretty`. |
| `defaults-lecture-never` | low | `Defaults lecture=never`. |
| `defaults-targetpw-optional` | low | `Defaults targetpw optional`. |

Programs treated as a shell escape: `sh`, `bash`, `zsh`, `dash`, `ksh`, `csh`,
`tcsh`, `fish`, `python`, `python3`, `perl`, `ruby`, `node`, `lua`, `awk`,
`gawk`, `mawk`, `nawk`, `ed`, `vi`, `vim`, `nvim`, `less`, `more`, `man`,
`find`, `tar`, `socat`, `nc`, `ncat`, `busybox`, `env`, `xargs`, `make`,
`tmux`, `screen`, `emacs`, `nano`, `pico`.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m sudovet --help
```

## Usage

```console
$ sudovet /etc/sudoers
$ sudovet /etc/sudoers.d
$ sudovet /etc/sudoers /etc/sudoers.d
$ sudovet sudoers --format json
$ sudovet sudoers --fail-on medium
```

A directory target reads `sudoers` in it and every file in `sudoers.d/`
(skipping names with a dot or a trailing `~`, as sudo does).

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` — print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file.

## Example

`examples/sudoers`:

```sudoers
# /etc/sudoers example with the usual problems

Defaults env_reset
Defaults !requiretty
Defaults lecture=never
Defaults targetpw optional

User_Alias ADMINS = alice, bob
Cmnd_Alias PKG = /usr/bin/apt, /usr/bin/apt-get

root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
ADMINS ALL = (ALL) NOPASSWD: ALL
deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app, /usr/bin/chmod 777 /srv/app/*
ops ALL=(ALL) /usr/bin/vim, /usr/bin/sudoedit /etc/app/*.conf
backup ALL=(ALL) /usr/bin/tar -czf /backup/*.tar.gz /srv
monitor ALL=(ALL) /usr/bin/journalctl -u app
```

```console
$ PYTHONPATH=src python3 -m sudovet examples/sudoers --fail-on never
```

```
HIGH line 13   nopasswd-all
       passwordless sudo is granted for ALL commands
       subject: ADMINS
HIGH line 15   shell-escape
       vim can run arbitrary commands or read arbitrary files through its arguments
       subject: /usr/bin/vim
HIGH line 15   sudoedit-unrestricted
       sudoedit access should be limited to specific files
       subject: /usr/bin/sudoedit /etc/app/*.conf
HIGH line 15   wildcard-command
       command contains a wildcard; the argument can be replaced with an option or another path
       subject: /usr/bin/sudoedit /etc/app/*.conf
HIGH line 16   shell-escape
       tar can run arbitrary commands or read arbitrary files through its arguments
       subject: /usr/bin/tar -czf /backup/*.tar.gz /srv
MED  line 14   chmod-chown-wildcard
       chmod with a wildcard argument lets the caller change any matching path
       subject: /usr/bin/chmod 777 /srv/app/*
MED  line 14   nopasswd-broad
       NOPASSWD is granted for a shell or wildcard command
       subject: /usr/bin/chmod 777 /srv/app/*
LOW  line 4    defaults-requiretty-off
       Defaults requiretty is off; sudo no longer needs a terminal
       subject: Defaults
LOW  line 5    defaults-lecture-never
       Defaults lecture never hides the sudo warning message
       subject: Defaults
LOW  line 6    defaults-targetpw-optional
       Defaults targetpw optional makes the password check ambiguous
       subject: Defaults

summary: 5 high, 2 medium, 3 low in 1 file(s)
```

The same run without `--fail-on never` exits `1` because of the `high` findings.

`examples/sudoers.clean` grants a single restart command without a password
and uses command aliases for the rest:

```console
$ PYTHONPATH=src python3 -m sudovet examples/sudoers.clean
sudovet: no findings in 1 file(s)
```

JSON output:

```json
{
  "files_scanned": 1,
  "summary": {
    "high": 5,
    "medium": 2,
    "low": 3
  },
  "findings": [
    {
      "rule": "nopasswd-all",
      "severity": "high",
      "message": "passwordless sudo is granted for ALL commands",
      "line": 13,
      "subject": "ADMINS"
    }
  ]
}
```

## How it reads a file

- A line ending in `\` continues on the next line; the finding is reported on
  the first line.
- A `#` comment is removed outside quotes.
- `Defaults` settings are accepted as `key=value`, `key value` and
  `!key` (which means `off`); a binding such as `Defaults:alice` is kept as
  the subject.
- A user list may span commas with spaces (`alice, bob host = ...`).
- `(runas)` is parsed before the command list; `:group` after the user is
  ignored.
- Tags are applied left to right; `PASSWD:` cancels `NOPASSWD:` for the
  commands that follow it.
- `Cmnd_Alias` names are expanded up to three levels, keeping the tags of the
  spec that uses the alias.
- `#include`, `#includedir` and `@include` lines are skipped (point the tool
  at those files directly).

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
