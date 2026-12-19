// SPDX-License-Identifier: GPL-3.0-only
#include <cstdio>
#include "monitor.hpp"
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <sys/socket.h>

namespace netadmin {
namespace {

struct DiagnosticSocket {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    ~DiagnosticSocket() {
        if (fd >= 0) close(fd);
    }
};

struct Request {
    nlmsghdr header{};
    inet_diag_req_v2 query{};
};

bool request_table(int fd, bool ipv6, bool udp) {
    Request request;
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.query));
    request.header.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.nlmsg_seq = 1;
    request.query.sdiag_family = ipv6 ? AF_INET6 : AF_INET;
    request.query.sdiag_protocol = udp ? IPPROTO_UDP : IPPROTO_TCP;
    request.query.idiag_states = UINT32_MAX;

    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    return sendto(fd, &request, request.header.nlmsg_len, 0,
                  reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) == request.header.nlmsg_len;
}

Record decode(const inet_diag_msg& msg, const std::string& protocol) {
    Record row;
    auto& socket = row.connection;
    socket.protocol = protocol;
    row.family = msg.idiag_family == AF_INET6 ? "ipv6" : "ipv4";
    row.source = "netlink";
    char address[INET6_ADDRSTRLEN]{};
    socket.local_address = inet_ntop(msg.idiag_family, msg.id.idiag_src, address, sizeof(address));
    socket.peer_address = inet_ntop(msg.idiag_family, msg.id.idiag_dst, address, sizeof(address));
    socket.local_port = ntohs(msg.id.idiag_sport);
    socket.peer_port = ntohs(msg.id.idiag_dport);
    socket.uid = msg.idiag_uid;
    socket.inode = msg.idiag_inode;
    char code[3]{};
    std::snprintf(code, sizeof(code), "%02X", static_cast<unsigned>(msg.idiag_state));
    socket.state = state_from_hex(code);
    if (protocol.starts_with("udp")) {
        socket.state = msg.idiag_state == 1 ? "ESTABLISHED" : "UNCONN";
    }
    row.tx_queue = msg.idiag_wqueue;
    row.rx_queue = msg.idiag_rqueue;
    row.timer = msg.idiag_timer;
    row.retransmits = msg.idiag_retrans;
    row.identity = identity(row);
    return row;
}

} // namespace

// Accept only a complete multipart kernel reply. The caller rolls back on failure.
bool read_netlink(const std::string& protocol, Snapshot& snapshot, std::size_t limit) {
    DiagnosticSocket socket;
    const bool ipv6 = protocol.ends_with('6');
    timeval timeout{2, 0};
    if (socket.fd < 0 ||
        setsockopt(socket.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
        !request_table(socket.fd, ipv6, protocol.starts_with("udp"))) return false;

    alignas(nlmsghdr) char buffer[65536];
    const auto start = snapshot.records.size();
    while (running.load()) {
        sockaddr_nl sender{};
        socklen_t size = sizeof(sender);
        const auto count = recvfrom(socket.fd, buffer, sizeof(buffer), MSG_TRUNC,
                                    reinterpret_cast<sockaddr*>(&sender), &size);
        if (count <= 0 || count > static_cast<ssize_t>(sizeof(buffer)) || sender.nl_pid != 0)
            return false;

        int left = static_cast<int>(count);
        for (auto* part = reinterpret_cast<nlmsghdr*>(buffer);
             NLMSG_OK(part, left); part = NLMSG_NEXT(part, left)) {
            if (part->nlmsg_seq != 1 || (part->nlmsg_flags & NLM_F_DUMP_INTR)) return false;
            if (part->nlmsg_type == NLMSG_DONE) {
                int status = 0;
                if (part->nlmsg_len >= NLMSG_LENGTH(sizeof(status)))
                    std::memcpy(&status, NLMSG_DATA(part), sizeof(status));
                if (status != 0) return false;
                const auto added = snapshot.records.size() - start;
                snapshot.counters.scanned_lines += added;
                snapshot.counters.parsed_lines += added;
                return true;
            }
            if (part->nlmsg_type != SOCK_DIAG_BY_FAMILY ||
                part->nlmsg_len < NLMSG_LENGTH(sizeof(inet_diag_msg)) ||
                snapshot.records.size() >= limit) return false;
            inet_diag_msg msg{};
            std::memcpy(&msg, NLMSG_DATA(part), sizeof(msg));
            if (msg.idiag_family != (ipv6 ? AF_INET6 : AF_INET)) return false;
            snapshot.records.push_back(decode(msg, protocol));
        }
        if (left != 0) return false;
    }
    return false;
}

} // namespace netadmin
