// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

std::vector<std::string> split(const std::string& value, char delimiter) {
    std::vector<std::string> result;
    std::istringstream stream(value);
    std::string item;

    while (std::getline(stream, item, delimiter)) {
        result.push_back(item);
    }

    return result;
}

std::uint64_t parse_unsigned(
    const std::string& value,
    int base,
    const std::string& field_name
) {
    if (value.empty()) {
        throw std::runtime_error(field_name + " is empty");
    }

    std::size_t position = 0;

    try {
        const auto parsed = std::stoull(value, &position, base);

        if (position != value.size()) {
            throw std::runtime_error(
                "Invalid " + field_name + ": " + value
            );
        }

        return parsed;
    } catch (const std::invalid_argument&) {
        throw std::runtime_error(
            "Invalid " + field_name + ": " + value
        );
    } catch (const std::out_of_range&) {
        throw std::runtime_error(
            field_name + " out of range: " + value
        );
    }
}

[[maybe_unused]] std::uint16_t parse_hex_port(const std::string& value) {
    const auto port = parse_unsigned(value, 16, "port");

    if (port > std::numeric_limits<std::uint16_t>::max()) {
        throw std::runtime_error("Port out of range");
    }

    return static_cast<std::uint16_t>(port);
}

std::string parse_ipv4(const std::string& hex_ip) {
    if (hex_ip.size() != 8) {
        throw std::runtime_error("Invalid IPv4 address field");
    }

    std::array<unsigned char, 4> bytes{};

    for (std::size_t i = 0; i < 4; ++i) {
        const auto byte = parse_unsigned(
            hex_ip.substr(i * 2, 2),
            16,
            "IPv4 byte"
        );

        bytes[std::endian::native == std::endian::little ? 3 - i : i] = static_cast<unsigned char>(byte);
    }

    char buffer[INET_ADDRSTRLEN]{};

    if (
        inet_ntop(
            AF_INET,
            bytes.data(),
            buffer,
            sizeof(buffer)
        ) == nullptr
    ) {
        throw std::runtime_error(
            std::string("inet_ntop IPv4 failed: ") +
            std::strerror(errno)
        );
    }

    return buffer;
}

std::string parse_ipv6(const std::string& hex_ip) {
    if (hex_ip.size() != 32) {
        throw std::runtime_error("Invalid IPv6 address field");
    }

    std::array<unsigned char, 16> bytes{};

    for (std::size_t word = 0; word < 4; ++word) {
        const std::size_t offset = word * 8;

        for (std::size_t byte = 0; byte < 4; ++byte) {
            const std::size_t source =
                offset + (std::endian::native == std::endian::little ? 3 - byte : byte) * 2;

            bytes[word * 4 + byte] =
                static_cast<unsigned char>(
                    parse_unsigned(
                        hex_ip.substr(source, 2),
                        16,
                        "IPv6 byte"
                    )
                );
        }
    }

    char buffer[INET6_ADDRSTRLEN]{};

    if (
        inet_ntop(
            AF_INET6,
            bytes.data(),
            buffer,
            sizeof(buffer)
        ) == nullptr
    ) {
        throw std::runtime_error(
            std::string("inet_ntop IPv6 failed: ") +
            std::strerror(errno)
        );
    }

    return buffer;
}

std::vector<std::string> split_fields(const std::string& line) {
    std::istringstream stream(line);
    std::vector<std::string> result;
    std::string field;
    while (stream >> field) {
        result.push_back(std::move(field));
    }
    return result;
}

std::optional<std::pair<std::string, std::uint16_t>> parse_endpoint(
    const std::string& value,
    bool ipv6
) {
    const auto position = value.rfind(':');
    if (position == std::string::npos) {
        return std::nullopt;
    }
    const auto port = number(
        std::string_view(value).substr(position + 1), 16
    );
    if (!port || *port > 65535) {
        return std::nullopt;
    }
    try {
        const auto address = value.substr(0, position);
        return std::make_pair(
            ipv6 ? parse_ipv6(address) : parse_ipv4(address),
            static_cast<std::uint16_t>(*port)
        );
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<Record> parse_socket(
    const std::string& line,
    const std::string& protocol
) {
    const auto fields = split_fields(line);
    if (fields.size() < 10) {
        return std::nullopt;
    }
    const bool ipv6 = protocol.find('6') != std::string::npos;
    const bool udp = protocol.rfind("udp", 0) == 0;
    const auto local = parse_endpoint(fields[1], ipv6);
    const auto remote = parse_endpoint(fields[2], ipv6);
    const auto uid = number(fields[7]);
    const auto inode = number(fields[9]);
    if (!local || !remote || !uid || !inode || *uid > UINT32_MAX) {
        return std::nullopt;
    }
    Record record;
    record.connection.protocol = protocol;
    record.connection.local_address = local->first;
    record.connection.local_port = local->second;
    record.connection.peer_address = remote->first;
    record.connection.peer_port = remote->second;
    record.connection.uid = static_cast<std::uint32_t>(*uid);
    record.connection.inode = *inode;
    record.connection.state = udp ? "UNCONN" : state_from_hex(fields[3]);
    if (udp && fields[3] == "01") {
        record.connection.state = "ESTABLISHED";
    }
    record.family = ipv6 ? "ipv6" : "ipv4";
    record.source = "/proc/net/" + protocol;

    auto queues = split(fields[4], ':');
    auto timer = split(fields[5], ':');
    if (queues.size() != 2 || timer.size() != 2 || fields[3].size() != 2 ||
        !number(fields[3], 16)) return std::nullopt;
    const auto tx = number(queues[0], 16);
    const auto rx = number(queues[1], 16);
    const auto mode = number(timer[0], 16);
    const auto retries = number(fields[6], 16);
    if (!tx || !rx || !mode || !retries) return std::nullopt;
    record.tx_queue = *tx;
    record.rx_queue = *rx;
    record.timer = *mode;
    record.retransmits = *retries;
    if (udp && fields.size() > 12) {
        record.drops = number(fields.back()).value_or(0);
    }
    record.identity = identity(record);
    return record;
}


// A missing header or a truncated scan cannot establish a lifecycle baseline.
bool read_proc(const Options& opt, const std::string& protocol, Snapshot& snapshot) {
    std::ifstream file(opt.proc_root + "/net/" + protocol);
    if (!file) {
        ++snapshot.counters.missing_files;
        return false;
    }
    ++snapshot.counters.opened_files;
    std::string line;
    if (!std::getline(file, line) || line.find("local_address") == std::string::npos) {
        return false;
    }
    bool complete = true;
    while (std::getline(file, line)) {
        if (snapshot.records.size() >= static_cast<unsigned>(opt.max_records)) return false;
        ++snapshot.counters.scanned_lines;
        auto row = parse_socket(line, protocol);
        if (!row) {
            complete = false;
            ++snapshot.counters.malformed_lines;
            continue;
        }
        ++snapshot.counters.parsed_lines;
        snapshot.records.push_back(std::move(*row));
    }
    return complete && !file.bad();
}

Snapshot capture(const Options& opt) {
    Snapshot snapshot;
    snapshot.captured_at = timestamp();
    snapshot.monotonic_at = std::chrono::steady_clock::now();
    std::vector<std::string> protocols;
    if (opt.show_tcp) {
        if (opt.show_ipv4) protocols.emplace_back("tcp");
        if (opt.show_ipv6) protocols.emplace_back("tcp6");
    }
    if (opt.show_udp) {
        if (opt.show_ipv4) protocols.emplace_back("udp");
        if (opt.show_ipv6) protocols.emplace_back("udp6");
    }

    for (const auto& protocol : protocols) {
        if (!opt.filter_protocol.empty() && opt.filter_protocol != "all" &&
            opt.filter_protocol != protocol) continue;
        ++snapshot.expected_tables;
        const auto start = snapshot.records.size();
        bool complete = false;
        if (opt.backend != "proc") {
            complete = read_netlink(protocol, snapshot, opt.max_records);
            snapshot.sources[protocol] = "netlink";
        }
        if (!complete && opt.backend != "netlink") {
            // Discard any interrupted dump before trying the same table in procfs.
            snapshot.records.resize(start);
            complete = read_proc(opt, protocol, snapshot);
            snapshot.sources[protocol] = "proc";
        }
        if (complete) {
            snapshot.complete_tables.insert(protocol);
        } else if (opt.strict || opt.backend == "netlink") {
            throw std::runtime_error("Incomplete socket table: " + protocol);
        } else {
            std::cerr << "Warning: incomplete socket table: " << protocol << '\n';
        }
    }
    resolve_owners(snapshot, opt);
    snapshot.counters.filtered_lines = std::erase_if(snapshot.records, [&](const Record& row) {
        return !filter(row, opt);
    });
    return snapshot;
}

} // namespace netadmin
