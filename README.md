# miniShell

A minimal Linux shell written in C that executes commands, blocks dangerous ones, supports a single pipe, and logs execution-time statistics.

Built as a second-year systems-programming project.

---

## Features

| Feature | Details |
|---|---|
| Command execution | `fork` + `execvp` for any program in `PATH` |
| Dangerous-command blocking | Exact matches are blocked; similar commands trigger a warning |
| Pipe support | Single pipe `cmd1 \| cmd2` via two child processes |
| Runtime statistics | Tracks last / average / min / max execution time |
| Time log | Appends each successful command and its runtime to a file |
| Input validation | Rejects double spaces (`ERR_SPACE`) and more than 7 arguments (`ERR_ARGS`) |

---

## Build

```bash
gcc -Wall -Wextra -o miniShell miniShell.c
```

Requires a POSIX-compatible system (Linux / macOS).

---

## Usage

```bash
./miniShell <danger_commands_file> <time_log_file>
```

| Argument | Description |
|---|---|
| `danger_commands_file` | Plain-text file, one dangerous command per line |
| `time_log_file` | File where successful command runtimes are appended |

### Example session

```
$ ./miniShell danger_commands.txt times.log

#cmd:0|#dangerous_cmd_blocked:0|last_cmd_time:0.00000|avg_time:0.00000|min_time:0.00000|max_time:0.00000>> ls -l
total 32
-rwxr-xr-x 1 user user 18432 ...

#cmd:1|#dangerous_cmd_blocked:0|last_cmd_time:0.00123|avg_time:0.00123|...>> rm -rf /
ERR: Dangerous command detected (rm -rf /). Execution prevented.

#cmd:1|#dangerous_cmd_blocked:1|...>> ls | grep miniShell
miniShell  miniShell.c

#cmd:2|#dangerous_cmd_blocked:1|...>> done
block count: 1
similar count: 0
```

---

## danger_commands_file format

One command per line. Example `danger_commands.txt`:

```
rm -rf /
shutdown -h now
mkfs /dev/sda
dd if=/dev/zero of=/dev/sda
```

---

## Prompt fields

```
#cmd:<N> | #dangerous_cmd_blocked:<N> | last_cmd_time:<s> | avg_time:<s> | min_time:<s> | max_time:<s>>>
```

| Field | Meaning |
|---|---|
| `#cmd` | Number of successfully completed commands |
| `#dangerous_cmd_blocked` | Number of exact dangerous-command matches blocked |
| `last_cmd_time` | Runtime of the previous successful command (seconds) |
| `avg_time` | Average runtime across all successful commands |
| `min_time` | Minimum runtime |
| `max_time` | Maximum runtime |

---

## Exit

Type `done` to quit. The shell prints the final block and similar-command counts before exiting.

---

## Known limitations

- Only a single `|` pipe is supported per command line.
- Pipe commands are not checked against the dangerous-commands list.
- No support for redirection (`>`, `<`, `>>`), background jobs (`&`), or shell built-ins (`cd`, `export`, …).

---

## License

MIT
