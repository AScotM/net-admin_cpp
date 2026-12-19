// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

std::string csv_escape(const std::string& value) {
    if (value.find_first_of(",\"\r\n") == std::string::npos) {
        return value;
    }
    std::string result = "\"";
    for (char c : value) {
        if (c == '"') {
            result += "\"\"";
        } else {
            result += c;
        }
    }
    result += '"';
    return result;
}

std::string json_string(const std::string& value) {
    return "\"" + json_escape(value) + "\"";
}

std::string json_record(const Record& record) {
    std::ostringstream out;
    out << '{';
    out << "\"protocol\":" << json_string(record.connection.protocol) << ',';
    out << "\"family\":" << json_string(record.family) << ',';
    out << "\"state\":" << json_string(record.connection.state) << ',';
    out << "\"local_address\":" << json_string(record.connection.local_address) << ',';
    out << "\"local_port\":" << record.connection.local_port << ',';
    out << "\"peer_address\":" << json_string(record.connection.peer_address) << ',';
    out << "\"peer_port\":" << record.connection.peer_port << ',';
    out << "\"uid\":" << record.connection.uid << ',';
    out << "\"username\":" << json_string(record.username) << ',';
    out << "\"inode\":" << record.connection.inode << ',';
    out << "\"process\":" << json_string(record.process_name) << ',';
    out << "\"command\":" << json_string(record.command) << ',';
    out << "\"pids\":[";
    for (std::size_t i = 0; i < record.pids.size(); ++i) {
        if (i != 0) out << ',';
        out << record.pids[i];
    }
    out << "],";

    out << "\"owners\":[";
    for (std::size_t index = 0; index < record.owners.size(); ++index) {
        const auto& owner = record.owners[index];
        if (index) out << ',';
        out << "{\"pid\":" << owner.pid << ",\"name\":" << json_string(owner.name)
            << ",\"command\":" << json_string(owner.command) << '}';
    }
    out << "],\"source\":" << json_string(record.source)
        << ",\"first_seen\":" << json_string(record.first_seen)
        << ",\"age_seconds\":" << record.age_seconds
        << ",\"observations\":" << record.observations << ',';
    out << "\"tx_queue\":" << record.tx_queue << ',';
    out << "\"rx_queue\":" << record.rx_queue << ',';
    out << "\"timer\":" << record.timer << ',';
    out << "\"retransmits\":" << record.retransmits << ',';
    out << "\"drops\":" << record.drops << ',';
    out << "\"event\":" << json_string(record.event) << ',';
    out << "\"identity\":" << json_string(record.identity);
    out << '}';
    return out.str();
}

std::string abbreviate(const std::string& raw, std::size_t width) {
    std::string value = raw;
    for (auto& c : value) if (static_cast<unsigned char>(c) < 32 || static_cast<unsigned char>(c) >= 127) c = '?';
    if (value.size() <= width) return value;
    if (width < 4) return value.substr(0, width);
    return value.substr(0, width - 3) + "...";
}

std::string table(
    const std::vector<Record>& records,
    const Options& opt,
    const std::string& captured_at
) {
    std::ostringstream out;
    if (opt.show_timestamp) out << "Timestamp: " << captured_at << '\n';
    if (opt.show_header) {
        out << std::left
            << std::setw(6) << "NETID"
            << std::setw(14) << "STATE"
            << std::setw(opt.compact ? 27 : 44) << "LOCAL"
            << std::setw(opt.compact ? 27 : 44) << "REMOTE";
        if (opt.show_uid) out << std::setw(9) << "UID";
        if (opt.show_inodes) out << std::setw(13) << "INODE";
        if (opt.show_pid) out << std::setw(12) << "PID";
        if (opt.show_users) out << std::setw(14) << "USER";
        if (opt.show_process) out << std::setw(18) << "PROCESS";
        if (opt.show_command) out << "COMMAND ";
        if (opt.changes) out << " EVENT";
        if (opt.history) out << " AGE(s) SAMPLES";
        if (opt.queue_threshold) out << " RX/TX FLAG";
        out << '\n';
    }
    const std::size_t endpoint_width = opt.compact ? 27 : 44;
    for (const auto& record : records) {
        const auto& c = record.connection;
        const auto local = endpoint(c.local_address, c.local_port);
        const auto remote = endpoint(c.peer_address, c.peer_port);
        out << std::left
            << std::setw(6) << c.protocol
            << std::setw(14) << c.state
            << std::setw(endpoint_width) << abbreviate(local, endpoint_width - 1)
            << std::setw(endpoint_width) << abbreviate(remote, endpoint_width - 1);
        if (opt.show_uid) out << std::setw(9) << c.uid;
        if (opt.show_inodes) out << std::setw(13) << c.inode;
        if (opt.show_pid) out << std::setw(12) << abbreviate(pid_list(record), 11);
        if (opt.show_users) out << std::setw(14) << abbreviate(record.username, 13);
        if (opt.show_process) out << std::setw(18) << abbreviate(record.process_name, 17);
        if (opt.show_command) out << abbreviate(record.command, opt.no_truncate ? 4096 : 64);
        if (opt.changes) out << ' ' << record.event;

        if (opt.history) out << ' ' << record.age_seconds << ' ' << record.observations;
        if (opt.queue_threshold) {
            out << ' ' << record.rx_queue << '/' << record.tx_queue;
            if (std::max(record.rx_queue, record.tx_queue) >= opt.queue_threshold) out << " HIGH";
        }
        out << '\n';
    }
    if (opt.show_totals) out << "Total: " << records.size() << '\n';
    return out.str();
}

std::string csv(
    const std::vector<Record>& records,
    const Options& opt, const Snapshot& snapshot
) {
    std::ostringstream out;
    if (opt.show_header) {
        out << "protocol,family,state,local_address,local_port,peer_address,peer_port,";
        out << "uid,username,inode,pids,process,command,tx_queue,rx_queue,";
        out << "retransmits,drops,event,timestamp,complete,source,age_seconds,observations\n";
    }
    for (const auto& record : records) {
        const auto& c = record.connection;
        out << csv_escape(c.protocol) << ',';
        out << csv_escape(record.family) << ',';
        out << csv_escape(c.state) << ',';
        out << csv_escape(c.local_address) << ',';
        out << c.local_port << ',';
        out << csv_escape(c.peer_address) << ',';
        out << c.peer_port << ',';
        out << c.uid << ',';
        out << csv_escape(record.username) << ',';
        out << c.inode << ',';
        out << csv_escape(pid_list(record)) << ',';
        out << csv_escape(record.process_name) << ',';
        out << csv_escape(record.command) << ',';
        out << record.tx_queue << ',';
        out << record.rx_queue << ',';
        out << record.retransmits << ',';
        out << record.drops << ',';
        out << csv_escape(record.event) << ',' << csv_escape(snapshot.captured_at)
            << ',' << (snapshot.complete_tables.size() == snapshot.expected_tables)
            << ',' << csv_escape(record.source) << ',' << record.age_seconds
            << ',' << record.observations << '\n';
    }
    return out.str();
}

std::string json(
    const std::vector<Record>& records,
    const Snapshot& snapshot,
    bool jsonl
) {
    std::ostringstream out;
    const bool complete = snapshot.complete_tables.size() == snapshot.expected_tables;
    const auto metadata = std::string("{\"complete\":") + (complete ? "true" : "false") +
                          ",\"timestamp\":" + json_string(snapshot.captured_at);
    if (jsonl) {
        for (const auto& record : records) {
            out << metadata;
            out << ",\"connection\":" << json_record(record) << "}\n";
        }
    } else {
        out << metadata;
        out << ",\"count\":" << records.size() << ",\"connections\":[";
        for (std::size_t i = 0; i < records.size(); ++i) {
            if (i != 0) out << ',';
            out << json_record(records[i]);
        }
        out << "]}\n";
    }
    return out.str();
}

std::map<std::string, std::size_t> count_by(
    const std::vector<Record>& records,
    const std::string& field
) {
    std::map<std::string, std::size_t> counts;
    for (const auto& record : records) {
        const auto value = sort_field(record, field);
        ++counts[value.empty() ? "unknown" : value];
    }
    return counts;
}

std::vector<std::pair<std::string, std::size_t>> top_entries(
    const std::map<std::string, std::size_t>& counts,
    int limit
) {
    std::vector<std::pair<std::string, std::size_t>> result(
        counts.begin(), counts.end()
    );
    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second > b.second;
        return a.first < b.first;
    });
    if (limit > 0 && result.size() > static_cast<unsigned>(limit)) {
        result.resize(static_cast<std::size_t>(limit));
    }
    return result;
}

std::string summary_section(
    const std::vector<Record>& records,
    const std::string& field,
    int top
) {
    std::ostringstream out;
    out << "\n" << uppercase(field) << " SUMMARY\n";
    out << std::string(38, '-') << '\n';
    for (const auto& [name, count] : top_entries(count_by(records, field), top)) {
        out << std::left << std::setw(28) << abbreviate(name, 27);
        out << std::right << std::setw(10) << count << '\n';
    }
    return out.str();
}

std::string statistics(
    const Snapshot& snapshot,
    const Options& opt,
    const std::optional<Delta>& delta
) {
    std::ostringstream out;
    const auto& c = snapshot.counters;
    out << "\nSNAPSHOT STATISTICS\n";
    out << "Captured: " << snapshot.captured_at << '\n';
    out << "Connections: " << snapshot.records.size() << '\n';
    out << "Scanned lines: " << c.scanned_lines << '\n';
    out << "Parsed lines: " << c.parsed_lines << '\n';
    out << "Malformed lines: " << c.malformed_lines << '\n';
    out << "Filtered lines: " << c.filtered_lines << '\n';
    out << "Opened files: " << c.opened_files << '\n';
    out << "Missing files: " << c.missing_files << '\n';
    out << "Scanned processes: " << c.scanned_processes << '\n';
    out << "Scanned descriptors: " << c.scanned_descriptors << '\n';
    out << "Matched descriptors: " << c.matched_descriptors << '\n';
    out << "Permission errors: " << c.permission_errors << '\n';
    if (delta) {
        out << "Created: " << delta->created.size() << '\n';
        out << "Removed: " << delta->removed.size() << '\n';
        out << "Updated: " << delta->updated.size() << '\n';
        out << "Unchanged: " << delta->unchanged << '\n';
    }
    if (opt.show_protocol_summary) out << summary_section(snapshot.records, "protocol", opt.top);
    if (opt.show_state_summary) out << summary_section(snapshot.records, "state", opt.top);
    if (opt.show_user_summary) out << summary_section(snapshot.records, "user", opt.top);
    if (opt.show_process_summary) out << summary_section(snapshot.records, "process", opt.top);
    if (opt.show_address_summary) out << summary_section(snapshot.records, "remote", opt.top);
    if (opt.show_port_summary) out << summary_section(snapshot.records, "local-port", opt.top);
    return out.str();
}

std::string observatory(const Snapshot& snapshot, const Options& opt) {
    const bool color = opt.color && isatty(STDOUT_FILENO) && opt.output_path.empty();
    const std::string cyan = color ? "\033[38;2;103;232;249m" : "";
    const std::string violet = color ? "\033[38;2;196;181;253m" : "";
    const std::string reset = color ? "\033[0m" : "";
    struct winsize size{};
    int width = 80;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0) {
        width = std::clamp<int>(size.ws_col, 40, 160);
    }
    std::ostringstream out;
    if (color && !opt.once) out << "\033[2J\033[H";
    out << cyan << "N E T  /  A D M I N  4.0" << reset << '\n';
    out << "Transport observatory  |  " << snapshot.captured_at << '\n';
    out << std::string(width, '-') << '\n';
    std::uint64_t tx = 0, rx = 0;
    std::size_t listeners = 0, wildcard = 0;
    for (const auto& r : snapshot.records) {
        tx += r.tx_queue;
        rx += r.rx_queue;
        if (r.connection.state == "LISTEN") {
            ++listeners;
            if (unspecified(r.connection.local_address)) ++wildcard;
        }
    }
    out << "Sockets " << snapshot.records.size() << "   Listeners " << listeners
        << "   Wildcard " << wildcard << '\n';
    out << "Queue units TX " << tx << " / RX " << rx << '\n';
    out << "Tables " << snapshot.complete_tables.size() << '/' << snapshot.expected_tables << '\n';
    out << "Sources";
    for (const auto& [protocol, source] : snapshot.sources) {
        out << "  " << protocol << "=" << source;
    }
    out << '\n';
    const auto counts = count_by(snapshot.records, "state");
    for (const auto& [state, count] : counts) {
        const auto bar = snapshot.records.empty() ? 0 : count * (width - 25) / snapshot.records.size();
        out << std::left << std::setw(15) << state << violet << std::string(bar, '=') << reset << ' ' << count << '\n';
    }
    const int height = 13;
    const int cols = width - 2;
    std::vector<std::string> canvas(height, std::string(cols, ' '));
    const int cx = cols / 2, cy = height / 2;
    canvas[cy][cx] = '@';
    for (const auto& r : snapshot.records) {
        const auto hash = std::hash<std::string>{}(r.identity);
        const double angle = (hash % 6283) / 1000.0;
        const double radius = 0.35 + (hash % 65) / 100.0;
        const int x = cx + static_cast<int>(std::cos(angle) * radius * (cx - 1));
        const int y = cy + static_cast<int>(std::sin(angle) * radius * (cy - 1));
        if (x == cx && y == cy) continue;
        canvas[y][x] = r.connection.state == "LISTEN" ? '+' : '*';
    }
    out << cyan << "Socket constellation" << reset << '\n';
    for (const auto& line : canvas) out << violet << line << reset << '\n';
    out << "@ host   + listener   * socket (hash-positioned, collisions possible)\n";
    out << summary_section(snapshot.records, "remote", std::min(opt.top, 5));
    return out.str();
}

std::string render(
    const std::vector<Record>& records,
    const Snapshot& snapshot,
    const Options& opt,
    const std::optional<Delta>& delta
) {
    std::string result;
    {

        if (opt.format == "prometheus") return metrics(snapshot, opt);
        if (opt.observatory && opt.format == "table") {
            return observatory(snapshot, opt) + history_summary(snapshot, opt);
        }
        if (opt.format == "json") {
            result = json(records, snapshot, false);
        } else if (opt.format == "jsonl") {
            result = json(records, snapshot, true);
        } else if (opt.format == "csv") {
            result = csv(records, opt, snapshot);
        } else {
            result = table(records, opt, snapshot.captured_at);
        }
    }
    if ((opt.statistics || opt.summary) && opt.format == "table") {
        result += statistics(snapshot, opt, delta);
    }
    if (opt.format == "table") result += history_summary(snapshot, opt);
    return result;
}

} // namespace netadmin
