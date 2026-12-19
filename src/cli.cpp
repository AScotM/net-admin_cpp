// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

void help(const char* program) {
    std::cout << "Usage: " << program << " [options]\n\n";
    std::cout << R"help(Monitoring:
  --version                  Show Net Admin version
  --backend proc|auto|netlink  Socket source (default proc)
  --cidr NETWORK/PREFIX      Match either endpoint, repeatable
  --history                  Show session totals and observed socket ages
  --queue-threshold N        Flag RX or TX queues at or above N raw units
  --format prometheus        Export one snapshot in text exposition format
  --observatory              Render socket constellation
  --max-records N            Cap collected sockets
  --max-descriptors N        Cap descriptor scans
  --once                     Capture one snapshot
  --watch N                  Capture repeatedly every N seconds
  --count N                  Stop after N snapshots
  --changes                  Show connection lifecycle changes
  --delta-only               Suppress first full snapshot
  --process                  Resolve owning PIDs and process names
  --command                  Include process command lines
  --users                    Resolve usernames
  --tcp-only                 Exclude UDP
  --udp-only                 Exclude TCP
  --ipv4-only                Exclude IPv6
  --ipv6-only                Exclude IPv4
  --no-listen                Exclude listening sockets
  --no-established           Exclude established sockets
  --no-loopback              Exclude loopback sockets
  --no-unspecified           Exclude wildcard endpoints
  --no-timewait              Exclude TIME_WAIT
  --no-closed                Exclude CLOSE
Filtering:
  --state TEXT               Match socket state
  --ip TEXT                  Match local or remote IP
  --local TEXT               Match local IP
  --remote TEXT              Match remote IP
  --port N                   Match local or remote port
  --protocol TEXT            Match protocol
  --family TEXT              Match address family
  --pid N                    Match owning PID
  --uid N                    Match socket UID
  --inode N                  Match socket inode
  --user TEXT                Match username
  --process-name TEXT        Match process name
  --command-filter TEXT      Match command line
  --text TEXT                Search multiple fields
  --min-port N               Lower port bound
  --max-port N               Upper port bound
  --min-uid N                Lower UID bound
  --max-uid N                Upper UID bound
  --min-pid N                Lower PID bound
  --max-pid N                Upper PID bound
  --case-sensitive           Enable case-sensitive substring filters
Output:
  --format table|json|jsonl|csv|prometheus
  --output PATH              Write output to file
  --sort FIELD               Sort by state, protocol, local, remote,
                             uid, inode, pid, local-port, remote-port,
                             tx, rx, user, process, command, family
  --reverse                  Reverse sort order
  --limit N                  Limit rows per snapshot
  --top N                    Limit summary categories
  --compact                  Narrow table columns
  --no-header                Suppress table/CSV header
  --no-timestamp             Suppress table timestamp
  --no-totals                Suppress table total
  --no-uid                   Hide UID column
  --no-inode                 Hide inode column
  --no-pid                   Hide PID column
  --unique                   Deduplicate by socket identity
  --statistics               Show capture diagnostics
  --summary                  Show summary diagnostics
  --summary-protocol         Show protocol counts
  --summary-state            Show state counts
  --summary-user             Show username counts
  --summary-process          Show process counts
  --summary-address          Show remote address counts
  --summary-port             Show local port counts
  --strict                   Fail on unavailable socket tables
  --proc-root PATH           Alternative procfs root for tests
  --max-scan-pids N          Cap process scans
  --no-color                 Disable observatory colors
  --help                     Show this help
)help";
}

int required_int(const std::string& value, const std::string& name) {
    const auto parsed = parse_integer(value);
    if (!parsed || *parsed < 0) {
        throw std::runtime_error("Invalid nonnegative " + name + ": " + value);
    }
    return *parsed;
}

std::string require_value(
    int argc,
    char* argv[],
    int& index,
    const std::string& option
) {
    if (index + 1 >= argc) {
        throw std::runtime_error(
            "Missing value for " + option
        );
    }

    return argv[++index];
}

Options parse_options(int argc, char* argv[]) {
    Options opt;
    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];

        if (argument == "--version") {
            std::cout << "Net Admin 4.0.0\n";
            std::exit(EXIT_SUCCESS);
        }
        if (argument == "--history") { opt.history = true; continue; }
        if (argument == "--advanced") continue;  // Legacy alias
        if (argument == "--no-color") { opt.color = false; continue; }
        if (argument == "--observatory") { opt.observatory = true; continue; }
        if (argument == "--help" || argument == "-h") {
            help(argv[0]);
            std::exit(EXIT_SUCCESS);
        }
        if (argument == "--once") { opt.once = true; continue; }
        if (argument == "--changes") { opt.changes = true; opt.once = false; continue; }
        if (argument == "--delta-only") { opt.delta_only = true; opt.changes = true; opt.once = false; continue; }
        if (argument == "--process") { opt.resolve_process = true; opt.show_process = true; continue; }
        if (argument == "--command") { opt.resolve_process = true; opt.show_command = true; continue; }
        if (argument == "--users") { opt.show_users = true; continue; }
        if (argument == "--tcp-only") { opt.show_udp = false; continue; }
        if (argument == "--udp-only") { opt.show_tcp = false; continue; }
        if (argument == "--ipv4-only") { opt.show_ipv6 = false; continue; }
        if (argument == "--ipv6-only") { opt.show_ipv4 = false; continue; }
        if (argument == "--no-listen") { opt.show_listening = false; continue; }
        if (argument == "--no-established") { opt.show_connected = false; continue; }
        if (argument == "--no-loopback") { opt.include_loopback = false; continue; }
        if (argument == "--no-unspecified") { opt.include_unspecified = false; continue; }
        if (argument == "--no-timewait") { opt.include_timewait = false; continue; }
        if (argument == "--no-closed") { opt.include_closed = false; continue; }
        if (argument == "--case-sensitive") { opt.case_sensitive = true; continue; }
        if (argument == "--reverse") { opt.reverse = true; continue; }
        if (argument == "--compact") { opt.compact = true; continue; }
        if (argument == "--no-header") { opt.show_header = false; continue; }
        if (argument == "--no-timestamp") { opt.show_timestamp = false; continue; }
        if (argument == "--no-totals") { opt.show_totals = false; continue; }
        if (argument == "--no-uid") { opt.show_uid = false; continue; }
        if (argument == "--no-inode") { opt.show_inodes = false; continue; }
        if (argument == "--no-pid") { opt.show_pid = false; continue; }
        if (argument == "--unique") { opt.unique = true; continue; }
        if (argument == "--statistics") { opt.statistics = true; continue; }
        if (argument == "--summary") { opt.summary = true; continue; }
        if (argument == "--summary-protocol") { opt.show_protocol_summary = true; opt.statistics = true; continue; }
        if (argument == "--summary-state") { opt.show_state_summary = true; opt.statistics = true; continue; }
        if (argument == "--summary-user") { opt.show_user_summary = true; opt.statistics = true; continue; }
        if (argument == "--summary-process") { opt.show_process_summary = true; opt.statistics = true; continue; }
        if (argument == "--summary-address") { opt.show_address_summary = true; opt.statistics = true; continue; }
        if (argument == "--summary-port") { opt.show_port_summary = true; opt.statistics = true; continue; }
        if (argument == "--strict") { opt.strict = true; continue; }
        const auto value = require_value(argc, argv, i, argument);

        if (argument == "--backend") {
            opt.backend = value;
            continue;
        }
        if (argument == "--cidr") {
            opt.networks.push_back(parse_network(value));
            continue;
        }
        if (argument == "--queue-threshold") {
            opt.queue_threshold = number(value).value_or(0);
            if (!opt.queue_threshold) throw std::runtime_error("Expected a positive queue threshold");
            continue;
        }
        if (argument == "--watch" || argument == "--interval") {
            const auto seconds = required_int(value, "watch");
            if (seconds < 1 || seconds > 3600) throw std::runtime_error("watch: 1..3600 seconds");
            opt.interval_ms = seconds * 1000;
            opt.once = false;
        } else if (argument == "--max-records") {
            opt.max_records = required_int(value, "max-records");
        } else if (argument == "--max-descriptors") {
            opt.max_descriptors = required_int(value, "max-descriptors");
        } else if (argument == "--count") {
            opt.count = required_int(value, "count");
            if (opt.count < 1) throw std::runtime_error("Expected a positive count");
            if (opt.count > 1) opt.once = false;
        } else if (argument == "--limit") {
            opt.limit = required_int(value, "limit");
        } else if (argument == "--top") {
            opt.top = required_int(value, "top");
        } else if (argument == "--max-scan-pids") {
            opt.max_scan_pids = required_int(value, "max-scan-pids");
        } else if (argument == "--min-port") {
            opt.min_port = required_int(value, "min-port");
        } else if (argument == "--max-port") {
            opt.max_port = required_int(value, "max-port");
        } else if (argument == "--min-uid") {
            opt.min_uid = required_int(value, "min-uid");
        } else if (argument == "--max-uid") {
            opt.max_uid = required_int(value, "max-uid");
        } else if (argument == "--min-pid") {
            opt.min_pid = required_int(value, "min-pid");
        } else if (argument == "--max-pid") {
            opt.max_pid = required_int(value, "max-pid");
        } else if (argument == "--state") {
            opt.filter_state = value;
        } else if (argument == "--ip") {
            opt.filter_ip = value;
        } else if (argument == "--local") {
            opt.filter_local = value;
        } else if (argument == "--remote") {
            opt.filter_remote = value;
        } else if (argument == "--port") {
            const auto port = required_int(value, "port");
            if (port > 65535) throw std::runtime_error("Port out of range");
            opt.filter_port = std::to_string(port);
        } else if (argument == "--protocol") {
            opt.filter_protocol = value;
        } else if (argument == "--family") {
            opt.filter_family = value;
        } else if (argument == "--pid") {
            opt.filter_pid = std::to_string(required_int(value, "pid"));
        } else if (argument == "--uid") {
            opt.filter_uid = std::to_string(required_int(value, "uid"));
        } else if (argument == "--inode") {
            const auto inode = number(value);
            if (!inode) throw std::runtime_error("Invalid inode");
            opt.filter_inode = std::to_string(*inode);
        } else if (argument == "--user") {
            opt.filter_user = value;
        } else if (argument == "--process-name") {
            opt.filter_process = value;
        } else if (argument == "--command-filter") {
            opt.filter_command = value;
        } else if (argument == "--text") {
            opt.filter_text = value;
        } else if (argument == "--sort") {
            opt.sort = value;
        } else if (argument == "--format") {
            opt.format = value;
        } else if (argument == "--output") {
            opt.output_path = value;
        } else if (argument == "--proc-root") {
            opt.proc_root = value;
        } else {
            throw std::runtime_error("Unknown option: " + argument);
        }

    }
    if (opt.min_uid >= 0 && opt.max_uid >= 0 && opt.min_uid > opt.max_uid)
        throw std::runtime_error("Invalid UID range");
    if (opt.min_pid >= 0 && opt.max_pid >= 0 && opt.min_pid > opt.max_pid)
        throw std::runtime_error("Invalid PID range");
    if (opt.backend != "auto" && opt.backend != "netlink" && opt.backend != "proc")
        throw std::runtime_error("Unknown backend");
    if (opt.proc_root != "/proc" && opt.backend != "proc")
        throw std::runtime_error("Custom proc roots require --backend proc");
    if (opt.format == "prometheus" && !opt.once)
        throw std::runtime_error("Prometheus requires a single snapshot");
    if ((!opt.show_tcp && !opt.show_udp) || (!opt.show_ipv4 && !opt.show_ipv6))
        throw std::runtime_error("Conflicting socket selection");
    if (opt.format != "table" && opt.format != "json" &&
        opt.format != "jsonl" && opt.format != "csv" && opt.format != "prometheus") {
        throw std::runtime_error("Invalid output format: " + opt.format);
    }
    if (opt.max_records < 1 || opt.max_records > 500000 ||
        opt.max_descriptors < 1 || opt.max_descriptors > 1000000 ||
        opt.max_scan_pids < 1) {
        throw std::runtime_error("Invalid collection budget");
    }
    if (opt.format == "json" && !opt.once) throw std::runtime_error("Use JSONL for watch mode");
    const std::set<std::string> protocols{"all", "tcp", "tcp6", "udp", "udp6"};
    if (!opt.filter_protocol.empty() && !protocols.contains(opt.filter_protocol)) {
        throw std::runtime_error("Invalid protocol");
    }
    if (!opt.filter_ip.empty()) {
        std::array<unsigned char,16> address{};
        char buffer[INET6_ADDRSTRLEN]{};
        int family = opt.filter_ip.find(':') == std::string::npos ? AF_INET : AF_INET6;
        if (inet_pton(family,opt.filter_ip.c_str(),address.data()) != 1) throw std::runtime_error("Invalid IP");
        inet_ntop(family,address.data(),buffer,sizeof(buffer));
        opt.filter_ip = buffer;
    }
    if (opt.changes && opt.once) {
        throw std::runtime_error("--changes requires --watch or --count with --watch");
    }
    if (opt.min_port > 65535 || opt.max_port > 65535) {
        throw std::runtime_error("Port bounds must be <= 65535");
    }
    if (opt.min_port >= 0 && opt.max_port >= 0 && opt.min_port > opt.max_port) {
        throw std::runtime_error("Invalid port range");
    }
    if (!opt.filter_user.empty() || opt.show_user_summary) opt.show_users = true;
    if (!opt.filter_process.empty() || !opt.filter_command.empty() ||
        !opt.filter_pid.empty() || opt.show_process_summary) opt.resolve_process = true;
    return opt;
}

} // namespace netadmin
