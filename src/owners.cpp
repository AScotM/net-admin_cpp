// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

std::string read_first_line(const std::string& path) {
    std::ifstream input(path);
    std::string result;
    if (input) {
        std::getline(input, result);
    }
    return result;
}

std::string read_command(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return {};
    }
    std::string result;
    result.resize(4096);
    input.read(result.data(), static_cast<std::streamsize>(result.size()));
    result.resize(static_cast<std::size_t>(input.gcount()));
    for (char& c : result) {
        if (c == '\0') {
            c = ' ';
        }
    }
    return trim(result);
}

bool digits(std::string_view value) {
    return !value.empty() && std::all_of(
        value.begin(), value.end(),
        [](unsigned char c) { return c >= '0' && c <= '9'; }
    );
}

std::string username(std::uint32_t uid) {
    long buffer_size = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buffer_size < 1024 || buffer_size > 1048576) {
        buffer_size = 16384;
    }
    std::vector<char> buffer(static_cast<std::size_t>(buffer_size));
    struct passwd pwd{};
    struct passwd* result = nullptr;
    const int status = getpwuid_r(
        static_cast<uid_t>(uid),
        &pwd,
        buffer.data(),
        buffer.size(),
        &result
    );
    if (status != 0 || result == nullptr || pwd.pw_name == nullptr) {
        return std::to_string(uid);
    }
    return pwd.pw_name;
}

std::unordered_map<std::uint64_t, std::vector<int>> owners(
    const Options& opt,
    Counters& counters
) {
    namespace fs = std::filesystem;
    std::unordered_map<std::uint64_t, std::vector<int>> owners;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(opt.scan_budget_ms);
    std::error_code ec;
    fs::directory_iterator it(
        opt.proc_root,
        fs::directory_options::skip_permission_denied,
        ec
    );
    fs::directory_iterator end;
    if (ec) {
        ++counters.permission_errors;
        return owners;
    }
    for (; it != end; it.increment(ec)) {
        if (ec) {
            ++counters.permission_errors;
            ec.clear();
            continue;
        }
        const auto name = it->path().filename().string();
        if (!digits(name)) continue;
        const auto pid_value = parse_integer(name);
        if (!pid_value) continue;
        const int pid = *pid_value;
        if (opt.min_pid >= 0 && pid < opt.min_pid) continue;
        if (opt.max_pid >= 0 && pid > opt.max_pid) continue;
        if (std::chrono::steady_clock::now() >= deadline) break;
        if (++counters.scanned_processes > static_cast<unsigned>(opt.max_scan_pids)) break;
        const auto fd_path = it->path() / "fd";
        std::error_code fd_error;
        fs::directory_iterator fd_it(
            fd_path,
            fs::directory_options::skip_permission_denied,
            fd_error
        );
        if (fd_error) {
            ++counters.permission_errors;
            continue;
        }
        for (; fd_it != end; fd_it.increment(fd_error)) {
            if (fd_error) {
                ++counters.permission_errors;
                fd_error.clear();
                continue;
            }
            if (counters.scanned_descriptors >= static_cast<unsigned>(opt.max_descriptors) ||
                std::chrono::steady_clock::now() >= deadline) return owners;
            ++counters.scanned_descriptors;
            std::error_code link_error;
            const auto link = fs::read_symlink(fd_it->path(), link_error);
            if (link_error) continue;
            const auto target = link.string();
            if (target.rfind("socket:[", 0) != 0 || target.back() != ']') continue;
            const auto inode = number(
                std::string_view(target).substr(8, target.size() - 9)
            );
            if (!inode) continue;
            ++counters.matched_descriptors;
            auto& entries = owners[*inode];
            if (std::find(entries.begin(), entries.end(), pid) == entries.end()) {
                entries.push_back(pid);
            }
        }
    }
    for (auto& [inode, pids] : owners) {
        std::sort(pids.begin(), pids.end());
    }
    return owners;
}

void enrich(
    Record& record,
    const Options& opt,
    const std::unordered_map<std::uint64_t, std::vector<int>>& owners,
    std::unordered_map<int, std::pair<std::string, std::string>>& process_cache,
    std::unordered_map<std::uint32_t, std::string>& user_cache
) {
    const auto uid = record.connection.uid;
    if (opt.show_users || !opt.filter_user.empty() || opt.show_user_summary) {
        const auto found = user_cache.find(uid);
        if (found == user_cache.end()) {
            record.username = username(uid);
            user_cache.emplace(uid, record.username);
        } else {
            record.username = found->second;
        }
    }
    const auto found = owners.find(record.connection.inode);
    if (found == owners.end()) return;
    record.pids = found->second;
    if (record.pids.empty()) return;

    for (int pid : record.pids) {
        auto [it, inserted] = process_cache.try_emplace(pid);
        auto& [name, command] = it->second;
        if (inserted) {
            const auto prefix = opt.proc_root + "/" + std::to_string(pid) + "/";
            name = trim(read_first_line(prefix + "comm"));
            if (opt.show_command || !opt.filter_command.empty()) {
                command = read_command(prefix + "cmdline");
            }
            // Process metadata may contain terminal control characters.
            for (auto* text : {&name, &command}) {
                for (char& ch : *text) {
                    if (std::iscntrl(static_cast<unsigned char>(ch))) ch = '?';
                }
            }
        }
        record.owners.push_back({pid, name, command});
        if (!record.process_name.empty()) record.process_name += ", ";
        record.process_name += name;
        if (!record.command.empty()) record.command += " | ";
        record.command += command;
    }
}

void resolve_owners(Snapshot& snapshot, const Options& opt) {
    const bool needs_owners = opt.resolve_process || opt.min_pid >= 0 || opt.max_pid >= 0;
    std::unordered_map<std::uint64_t, std::vector<int>> holders;
    if (needs_owners) holders = owners(opt, snapshot.counters);
    std::unordered_map<int, std::pair<std::string, std::string>> process_cache;
    std::unordered_map<std::uint32_t, std::string> user_cache;
    for (auto& row : snapshot.records) {
        enrich(row, opt, holders, process_cache, user_cache);
    }
}

} // namespace netadmin
