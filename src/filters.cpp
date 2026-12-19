// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

bool filter(const Record& record, const Options& opt) {
    const auto& c = record.connection;
    if (!opt.show_tcp && c.protocol.rfind("tcp", 0) == 0) return false;
    if (!opt.show_udp && c.protocol.rfind("udp", 0) == 0) return false;
    if (!opt.show_ipv4 && record.family == "ipv4") return false;
    if (!opt.show_ipv6 && record.family == "ipv6") return false;
    if (!opt.show_listening && c.state == "LISTEN") return false;
    if (!opt.show_connected && c.state == "ESTABLISHED") return false;
    if (!opt.include_timewait && c.state == "TIME_WAIT") return false;
    if (!opt.include_closed && c.state == "CLOSE") return false;
    if (!opt.include_loopback &&
        (loopback(c.local_address) || loopback(c.peer_address))) return false;
    if (!opt.include_unspecified &&
        (unspecified(c.local_address) || unspecified(c.peer_address))) return false;
    if (opt.min_uid >= 0 && c.uid < static_cast<unsigned>(opt.min_uid)) return false;
    if (opt.max_uid >= 0 && c.uid > static_cast<unsigned>(opt.max_uid)) return false;

    // Both bounds must apply to the same endpoint.
    auto in_range = [&](int port) {
        return (opt.min_port < 0 || port >= opt.min_port) &&
               (opt.max_port < 0 || port <= opt.max_port);
    };
    if (!in_range(c.local_port) && !in_range(c.peer_port)) return false;
    if (!opt.networks.empty()) {
        auto matches = [&](const Network& network) {
            return network.matches(c.local_address) || network.matches(c.peer_address);
        };
        if (std::none_of(opt.networks.begin(), opt.networks.end(), matches)) return false;
    }
    if (!contains(c.state, opt.filter_state, opt.case_sensitive)) return false;
    if (!opt.filter_protocol.empty() && opt.filter_protocol != "all" && c.protocol != opt.filter_protocol) return false;
    if (!contains(record.family, opt.filter_family, opt.case_sensitive)) return false;
    if (!opt.filter_ip.empty() &&
        c.local_address != opt.filter_ip &&
        c.peer_address != opt.filter_ip) return false;
    if (!contains(c.local_address, opt.filter_local, opt.case_sensitive)) return false;
    if (!contains(c.peer_address, opt.filter_remote, opt.case_sensitive)) return false;
    if (!opt.filter_port.empty() &&
        std::to_string(c.local_port) != opt.filter_port &&
        std::to_string(c.peer_port) != opt.filter_port) return false;
    if (!opt.filter_uid.empty() && std::to_string(c.uid) != opt.filter_uid) return false;
    if (!opt.filter_inode.empty() && std::to_string(c.inode) != opt.filter_inode) return false;

    if (!opt.filter_pid.empty() || !opt.filter_command.empty() ||
        !opt.filter_process.empty() || opt.min_pid >= 0 || opt.max_pid >= 0) {
        auto matches = [&](const Owner& owner) {
            return (opt.filter_pid.empty() || std::to_string(owner.pid) == opt.filter_pid) &&
                   contains(owner.name, opt.filter_process, opt.case_sensitive) &&
                   contains(owner.command, opt.filter_command, opt.case_sensitive);
        };
        if (std::none_of(record.owners.begin(), record.owners.end(), matches)) return false;
    }
    if (!contains(record.username, opt.filter_user, opt.case_sensitive)) return false;
    if (!opt.filter_text.empty()) {
        const auto haystack = c.protocol + " " + c.state + " " +
            c.local_address + " " + c.peer_address + " " +
            record.command + " " + record.process_name + " " + record.username;
        if (!contains(haystack, opt.filter_text, opt.case_sensitive)) return false;
    }
    return true;
}


Network parse_network(const std::string& value) {
    Network network;
    const auto slash = value.find('/');
    const auto address = value.substr(0, slash);
    network.family = address.find(':') == std::string::npos ? AF_INET : AF_INET6;
    const int bits = network.family == AF_INET ? 32 : 128;
    const auto prefix = slash == std::string::npos ? -1 : parse_integer(value.substr(slash + 1)).value_or(-1);
    if (prefix < 0 || prefix > bits ||
        inet_pton(network.family, address.c_str(), network.bytes.data()) != 1) {
        throw std::runtime_error("Invalid CIDR network: " + value);
    }
    network.prefix = prefix;
    return network;
}

bool Network::matches(const std::string& address) const {
    std::array<unsigned char, 16> candidate{};
    if (inet_pton(family, address.c_str(), candidate.data()) != 1) return false;
    for (int bit = 0; bit < prefix; ++bit) {
        const auto mask = 0x80 >> (bit % 8);
        if ((candidate[bit / 8] ^ bytes[bit / 8]) & mask) return false;
    }
    return true;
}

} // namespace netadmin
