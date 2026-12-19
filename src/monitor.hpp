// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <algorithm>
#include <bit>
#include <deque>
#include <sys/ioctl.h>
#include <cctype>
#include <filesystem>
#include <map>
#include <set>
#include <unordered_set>
#include <tuple>
#include <charconv>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <cmath>
#include <numeric>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include <arpa/inet.h>
#include <unistd.h>

namespace netadmin {

extern std::atomic<bool> running;
struct Connection {
    std::string protocol;
    std::string state;
    std::string local_address;
    std::uint16_t local_port{};
    std::string peer_address;
    std::uint16_t peer_port{};
    std::uint32_t uid{};
    std::uint64_t inode{};
};


struct Network {
    int family{};
    int prefix{};
    std::array<unsigned char, 16> bytes{};
    bool matches(const std::string& address) const;
};

struct Owner {
    int pid;
    std::string name;
    std::string command;
};

struct Options {
    bool once = true;
    bool color = true;
    bool resolve_process = false;
    bool changes = false;
    bool summary = false;
    bool show_listening = true;
    bool show_connected = true;
    bool show_udp = true;
    bool show_tcp = true;
    bool show_ipv4 = true;
    bool show_ipv6 = true;
    bool show_header = true;
    bool show_timestamp = true;
    bool strict = false;
    bool delta_only = false;
    bool show_users = false;
    bool show_command = false;
    bool show_process = false;
    bool unique = false;
    bool reverse = false;
    bool statistics = false;
    bool show_inodes = true;
    bool show_uid = true;
    bool show_pid = true;
    bool show_totals = true;
    bool show_protocol_summary = false;
    bool show_state_summary = false;
    bool show_user_summary = false;
    bool show_process_summary = false;
    bool show_port_summary = false;
    bool show_address_summary = false;
    bool include_loopback = true;
    bool include_unspecified = true;
    bool include_timewait = true;
    bool include_closed = true;
    bool compact = false;
    bool no_truncate = false;
    bool case_sensitive = false;
    int interval_ms = 2000;
    int max_records = 50000;
    int max_descriptors = 100000;
    int scan_budget_ms = 500;
    bool observatory = false;
    int count = 0;
    int limit = 0;
    int top = 10;
    int min_uid = -1;
    int max_uid = -1;
    int min_pid = -1;
    int max_pid = -1;
    int min_port = -1;
    int max_port = -1;
    std::string backend = "proc";
    std::vector<Network> networks;
    std::uint64_t queue_threshold = 0;
    bool history = false;
    int max_scan_pids = 100000;
    std::string format = "table";
    std::string sort = "protocol";
    std::string filter_state;
    std::string filter_ip;
    std::string filter_protocol;
    std::string filter_command;
    std::string filter_user;
    std::string filter_local;
    std::string filter_remote;
    std::string filter_family;
    std::string filter_process;
    std::string filter_port;
    std::string filter_pid;
    std::string filter_uid;
    std::string filter_inode;
    std::string filter_text;
    std::string output_path;
    std::string proc_root = "/proc";
};

struct Record {
    Connection connection;
    std::string command;
    std::string process_name;
    std::string username;
    std::string family;
    std::string source;
    std::string identity;
    std::string event;
    std::string first_seen;
    std::chrono::steady_clock::time_point first_sample;
    std::vector<int> pids;
    std::vector<Owner> owners;
    std::uint64_t age_seconds = 0;
    std::uint64_t tx_queue = 0;
    std::uint64_t rx_queue = 0;
    std::uint64_t drops = 0;
    std::uint64_t timer = 0;
    std::uint64_t retransmits = 0;
    std::uint64_t observations = 0;
};

struct Counters {
    std::uint64_t scanned_lines = 0;
    std::uint64_t parsed_lines = 0;
    std::uint64_t malformed_lines = 0;
    std::uint64_t filtered_lines = 0;
    std::uint64_t opened_files = 0;
    std::uint64_t missing_files = 0;
    std::uint64_t permission_errors = 0;
    std::uint64_t scanned_processes = 0;
    std::uint64_t scanned_descriptors = 0;
    std::uint64_t matched_descriptors = 0;
};

struct Snapshot {
    std::vector<Record> records;
    Counters counters;
    std::string captured_at;
    std::chrono::steady_clock::time_point monotonic_at;
    std::uint64_t observed_total = 0;
    std::uint64_t peak = 0;
    std::size_t samples = 0;
    std::map<std::string, std::string> sources;
    std::set<std::string> complete_tables;

    std::size_t expected_tables = 0;
};

struct Delta {
    std::vector<Record> created;
    std::vector<Record> removed;
    std::vector<Record> updated;
    std::size_t unchanged = 0;
};


// Shared interfaces. Helpers used by only one module stay in its source file.
std::string lowercase(std::string value);
std::string uppercase(std::string value);
std::string timestamp();
std::string state_from_hex(const std::string& code);
std::string endpoint(const std::string& address, std::uint16_t port);
std::string identity(const Record& record);
std::string pid_list(const Record& record);
std::string json_escape(const std::string& value);
std::optional<std::uint64_t> number(std::string_view value, int base = 10);
std::optional<int> parse_integer(std::string_view value);
bool loopback(const std::string& address);
bool unspecified(const std::string& address);
bool contains(const std::string& value, const std::string& needle, bool sensitive);
bool filter(const Record& record, const Options& opt);
Network parse_network(const std::string& value);
Options parse_options(int argc, char* argv[]);
void resolve_owners(Snapshot& snapshot, const Options& opt);
bool read_netlink(const std::string& protocol, Snapshot& snapshot, std::size_t limit);
Snapshot capture(const Options& opt);
Delta compare(const Snapshot& previous, const Snapshot& current);
std::vector<Record> delta_records(const Delta& delta);
void sort_records(std::vector<Record>& records, const Options& opt);
std::string sort_field(const Record& record, const std::string& field);
std::string render(const std::vector<Record>& records, const Snapshot& snapshot,
                   const Options& opt, const std::optional<Delta>& delta);
std::string metrics(const Snapshot& snapshot, const Options& opt);
void update_history(Snapshot& current, const Snapshot* previous);
std::string history_summary(const Snapshot& snapshot, const Options& opt);
} // namespace netadmin
