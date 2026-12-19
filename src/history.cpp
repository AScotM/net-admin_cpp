// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

// Keep just the previous sample. Never infer continuity across incomplete tables.
void update_history(Snapshot& current, const Snapshot* previous) {
    std::unordered_map<std::string, const Record*> known;
    current.samples = 1;
    current.peak = current.records.size();
    if (previous) {
        current.samples += previous->samples;
        current.peak = std::max(current.peak, previous->peak);
        current.observed_total = previous->observed_total;
        for (const auto& row : previous->records) {
            const auto& protocol = row.connection.protocol;
            if (previous->complete_tables.contains(protocol) &&
                current.complete_tables.contains(protocol) &&
                previous->sources.at(protocol) == current.sources.at(protocol)) {
                known.emplace(row.identity, &row);
            }
        }
    }

    for (auto& row : current.records) {
        auto match = known.find(row.identity);
        if (match == known.end()) {
            row.first_seen = current.captured_at;
            row.first_sample = current.monotonic_at;
            row.observations = 1;
            ++current.observed_total;
        } else {
            const auto& old = *match->second;
            row.first_seen = old.first_seen;
            row.first_sample = old.first_sample;
            row.observations = old.observations + 1;
            const auto elapsed = current.monotonic_at - row.first_sample;
            row.age_seconds = std::chrono::duration_cast<std::chrono::seconds>(elapsed).count();
        }
    }
}

std::string history_summary(const Snapshot& snapshot, const Options& opt) {
    std::ostringstream out;
    if (opt.history) {
        out << "Samples " << snapshot.samples << "  Observed runs " << snapshot.observed_total
            << "  Peak sockets " << snapshot.peak << '\n';
    }
    if (opt.queue_threshold) {
        std::size_t high = 0;
        for (const auto& row : snapshot.records) {
            if (std::max(row.rx_queue, row.tx_queue) >= opt.queue_threshold) ++high;
        }
        out << "Sockets at or above " << opt.queue_threshold << " queue units: " << high << '\n';
    }
    return out.str();
}

std::string metrics(const Snapshot& snapshot, const Options& opt) {
    std::ostringstream out;
    using Group = std::pair<std::string, std::string>;
    std::map<Group, std::size_t> counts;
    std::map<Group, std::uint64_t> queues;
    std::size_t high = 0;
    for (const auto& row : snapshot.records) {
        const auto& socket = row.connection;
        ++counts[{socket.protocol, socket.state}];
        queues[{socket.protocol, "rx"}] += row.rx_queue;
        queues[{socket.protocol, "tx"}] += row.tx_queue;
        if (std::max(row.rx_queue, row.tx_queue) >= opt.queue_threshold) ++high;
    }

    out << "# TYPE net_admin_complete gauge\nnet_admin_complete "
        << (snapshot.complete_tables.size() == snapshot.expected_tables) << '\n';
    out << "# TYPE net_admin_sockets gauge\n";
    for (const auto& [key, count] : counts) {
        out << "net_admin_sockets{protocol=\"" << key.first << "\",state=\""
            << key.second << "\"} " << count << '\n';
    }
    out << "# TYPE net_admin_queue_units gauge\n";
    for (const auto& [key, value] : queues) {
        out << "net_admin_queue_units{protocol=\"" << key.first << "\",direction=\""
            << key.second << "\"} " << value << '\n';
    }
    if (opt.queue_threshold) {
        out << "# TYPE net_admin_high_queue_sockets gauge\nnet_admin_high_queue_sockets "
            << high << '\n';
    }
    return out.str();
}

} // namespace netadmin
