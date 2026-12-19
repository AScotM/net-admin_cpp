// SPDX-License-Identifier: GPL-3.0-only
// Compile the decoder into this test so it stays private to the collector.
#include "../src/netlink.cpp"
#include <cassert>

namespace netadmin {
std::atomic<bool> running{true};
}

int main() {
    inet_diag_msg msg{};
    msg.idiag_family = AF_INET;
    msg.idiag_state = 10;
    msg.idiag_inode = 42;
    msg.idiag_rqueue = 3;
    msg.idiag_wqueue = 128;
    msg.id.idiag_sport = htons(8080);
    inet_pton(AF_INET, "127.0.0.1", msg.id.idiag_src);
    const auto listener = netadmin::decode(msg, "tcp");
    assert(listener.connection.local_address == "127.0.0.1");
    assert(listener.connection.local_port == 8080);
    assert(listener.connection.state == "LISTEN");
    assert(listener.rx_queue == 3 && listener.tx_queue == 128);
    assert(listener.connection.inode == 42);

    msg.idiag_family = AF_INET6;
    msg.idiag_state = 7;
    inet_pton(AF_INET6, "2001:db8::1", msg.id.idiag_src);
    const auto datagram = netadmin::decode(msg, "udp6");
    assert(datagram.connection.local_address == "2001:db8::1");
    assert(datagram.connection.state == "UNCONN");
    std::cout << "Netlink decoder checks passed\n";
}
