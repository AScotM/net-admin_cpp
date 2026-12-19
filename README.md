# Net Admin 4.0.0

A read-only Linux TCP and UDP monitor written in C++20. It shows the sockets
visible in the current network namespace. The program opens no listening
service and needs no third-party runtime libraries.

## Build and run

Use a C++20 compiler, Linux userspace headers and Make. Python 3 is used only
by the tests. On Fedora, Rocky Linux or AlmaLinux, install missing build tools
with `sudo dnf install gcc-c++ make kernel-headers python3`.

```bash
make -j2
make test
./net-admin --once
./net-admin --help
```

For a direct build without Make, run the following from the project root.

```bash
g++ -std=c++20 -O2 -Wall -Wextra -Wpedantic src/*.cpp -o net-admin
```

Version 4 replaces the single net-admin.cpp file with sources in src/.
When updating an existing checkout, retire the old source and README after
checking local changes. Keep the Makefile beside src/ and tests/.
Run `make clean` to remove compiled objects and executables.

## Inspect a service

```bash
./net-admin --tcp-only --state LISTEN --process --users
./net-admin --port 443 --process --summary-state
./net-admin --udp-only --ipv6-only --statistics
./net-admin --cidr 192.168.100.0/24 --cidr fd00::/8
./net-admin --min-port 8000 --max-port 8099 --sort local-port
```

- A port range applies to either endpoint. Both bounds must hold for that endpoint.
- Repeating --cidr selects the union of the networks. --ip matches an exact
  address. --local and --remote are substring filters.
- --protocol tcp selects the IPv4 TCP table. Use --tcp-only for both families.
- --process scans visible /proc/PID/fd entries and resolves shared owners.
  Use JSON for the complete PID-to-name mapping. The table abbreviates long
  fields. PID and process-name filters must match the same holder.
- Command lines can contain private values. Only --command or --command-filter
  requests command-line data. Either option may expose it in structured output.
- Permission limits, PID reuse, descriptor churn and scan budgets can leave
  ownership incomplete. The default process scan has a cooperative 500 ms
  budget, a 100000 PID cap and a 100000 descriptor cap.

## Watch a changing system

```bash
./net-admin --observatory --watch 2 --history
./net-admin --watch 2 --count 5 --history --queue-threshold 1024
./net-admin --watch 2 --changes --statistics
./net-admin --watch 1 --delta-only --count 10 --format jsonl
```

By default one snapshot is printed. Watch intervals are seconds between
samples. Ctrl+C and SIGTERM stop the loop. The observatory plots sockets by
identity hash. Multiple sockets can share a cell. It also shows the source
used for each table, state counts, queue totals and optional session statistics.

--changes prints the initial snapshot and then created, updated and removed
records. --delta-only skips the initial display. Identity uses protocol,
addresses, ports and inode. State, queue, retransmission, drop and PID changes
can trigger updates. Filters apply before comparison. --limit affects displayed
rows after sorting. --max-records bounds collection before filtering.

--history shows the elapsed seconds since first observation, consecutive
sample count, peak visible sockets and the number of observation runs. The
monitor retains one previous snapshot. Each run starts when an identity is
first seen or reappears after a gap. Incomplete tables and changes of backend
reset continuity for the affected protocol. Socket lifetimes are estimates.
A short connection can begin and end between samples.

--queue-threshold flags sockets with either queue at or above the specified
raw value. Choose a threshold appropriate to the protocol, state and source.
Listener counters can represent backlog counts or limits. A HIGH flag alone
does not establish congestion.

## Choose a data source

| Option | Behavior |
| --- | --- |
| --backend proc | Default. Read tcp, tcp6, udp and udp6 in /proc/net |
| --backend auto | Try Linux SOCK_DIAG first for each selected table and fall back to procfs on failure |
| --backend netlink | Require complete kernel diagnostic dumps and fail if unavailable |

Use --strict to fail on missing, malformed or truncated tables. A valid header
with zero rows represents an empty table. An empty file is incomplete. Custom
--proc-root paths use the proc backend. Process ownership always uses procfs.

Netlink listener queues can differ from procfs. The basic diagnostic messages
do not provide UDP drops, so that field stays zero with Netlink. Check the
source field before interpreting counters.

## Export and automate

```bash
./net-admin --format json --output sockets.json
./net-admin --watch 2 --count 3 --format csv --output sockets.csv
./net-admin --watch 2 --count 3 --format jsonl --output sockets.jsonl
./net-admin --strict --format prometheus --queue-threshold 1024
```

JSON and Prometheus use one snapshot. JSONL emits one object per row.
CSV writes a single header per invocation. Both streaming formats include
timestamps and table completeness on each row. Empty samples produce no rows.
The complete flag describes socket tables only. Errors go to stderr, and
failed writes return a nonzero exit status.

--output opens the file after the first successful render and truncates it.
Writes are direct. To publish metrics for a textfile collector, write to a
temporary file in the same directory and move it into place on success.

```bash
./net-admin --strict --format prometheus --output net_admin.tmp &&
    mv -f net_admin.tmp net_admin.prom
```

Metrics include net_admin_complete, net_admin_sockets, net_admin_queue_units
and, when a threshold is set, net_admin_high_queue_sockets. They summarize
the filtered snapshot before display limits. No HTTP endpoint is started.

## Editing guide

| File in src/ | Responsibility |
| --- | --- |
| monitor.hpp | Shared types, defaults and public function declarations |
| main.cpp | Sampling loop, output checks and signals |
| cli.cpp | Help text, arguments and validation |
| collector.cpp | procfs decoding, completeness and backend selection |
| netlink.cpp | Linux diagnostic requests and multipart replies |
| owners.cpp | Process, descriptor and username lookup |
| filters.cpp | Endpoint, CIDR, process and state filters |
| lifecycle.cpp | Snapshot comparison, sorting and limits |
| history.cpp | Observed lifetimes, queue summaries and Prometheus gauges |
| output.cpp | Tables, JSON, JSONL, CSV and observatory |
| common.cpp | Shared conversions, identities and timestamps |

The Makefile discovers new src/*.cpp files automatically. Tests include
procfs fixtures, synthetic Netlink messages and live local TCP/UDP sockets.
IPv6 loopback tests skip if unavailable. To verify the kernel transport on
a host that permits diagnostic sockets, run the following.

```bash
./net-admin --backend netlink --once --statistics
./net-admin --backend auto --observatory
```

## License

GPL-3.0-only. See LICENSE.
