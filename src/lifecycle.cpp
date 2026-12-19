// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

std::string key(const Record& record) {
    return record.identity;
}

bool different(const Record& a, const Record& b) {
    return a.connection.state != b.connection.state ||
        a.tx_queue != b.tx_queue || a.rx_queue != b.rx_queue ||
        a.retransmits != b.retransmits || a.drops != b.drops ||
        a.pids != b.pids;
}

Delta compare(
    const Snapshot& previous,
    const Snapshot& current
) {
    Delta result;
    auto comparable = [&](const std::string& protocol) {
        return previous.complete_tables.contains(protocol) &&
               current.complete_tables.contains(protocol) &&
               previous.sources.at(protocol) == current.sources.at(protocol);
    };
    std::unordered_map<std::string, const Record*> old_records;
    std::unordered_map<std::string, const Record*> new_records;
    for (const auto& record : previous.records) {
        old_records[key(record)] = &record;
    }
    for (const auto& record : current.records) {
        new_records[key(record)] = &record;
        const auto found = old_records.find(key(record));
        if (!comparable(record.connection.protocol)) continue;
        if (found == old_records.end()) {
            auto created = record;
            created.event = "created";

            result.created.push_back(std::move(created));
        } else if (different(*found->second, record)) {
            auto updated = record;
            updated.event = "updated";

            result.updated.push_back(std::move(updated));
        } else {
            ++result.unchanged;
        }
    }
    for (const auto& record : previous.records) {
        if (!comparable(record.connection.protocol)) continue;
        if (new_records.find(key(record)) == new_records.end()) {
            auto removed = record;
            removed.event = "removed";

            result.removed.push_back(std::move(removed));
        }
    }
    return result;
}

std::vector<Record> delta_records(const Delta& delta) {
    std::vector<Record> result;
    result.reserve(delta.created.size() + delta.removed.size() + delta.updated.size());
    result.insert(result.end(), delta.created.begin(), delta.created.end());
    result.insert(result.end(), delta.removed.begin(), delta.removed.end());
    result.insert(result.end(), delta.updated.begin(), delta.updated.end());
    return result;
}

std::string sort_field(const Record& record, const std::string& field) {
    const auto& c = record.connection;
    if (field == "state") return c.state;
    if (field == "protocol") return c.protocol;
    if (field == "local") return c.local_address;
    if (field == "remote") return c.peer_address;
    if (field == "user") return record.username;
    if (field == "process") return record.process_name;
    if (field == "command") return record.command;
    if (field == "family") return record.family;
    if (field == "event") return record.event;
    if (field == "uid") return std::to_string(c.uid);
    if (field == "inode") return std::to_string(c.inode);
    if (field == "pid") return pid_list(record);
    if (field == "local-port") return std::to_string(c.local_port);
    if (field == "remote-port") return std::to_string(c.peer_port);
    if (field == "tx") return std::to_string(record.tx_queue);
    if (field == "rx") return std::to_string(record.rx_queue);
    return c.protocol;
}

std::uint64_t sort_number(const Record& record, const std::string& field) {
    const auto& c = record.connection;
    if (field == "uid") return c.uid;
    if (field == "inode") return c.inode;
    if (field == "local-port") return c.local_port;
    if (field == "remote-port") return c.peer_port;
    if (field == "tx") return record.tx_queue;
    if (field == "rx") return record.rx_queue;
    if (field == "pid") return record.pids.empty() ? 0 : record.pids.front();
    return 0;
}

bool numeric_sort_field(const std::string& field) {
    static const std::set<std::string> fields{
        "uid", "inode", "local-port", "remote-port", "tx", "rx", "pid"
    };
    return fields.count(field) != 0;
}

void sort_records(std::vector<Record>& records, const Options& opt) {
    const bool numeric = numeric_sort_field(opt.sort);
    std::stable_sort(records.begin(), records.end(), [&](const auto& a, const auto& b) {
        if (numeric) {
            const auto left = sort_number(a, opt.sort);
            const auto right = sort_number(b, opt.sort);
            if (left != right) return opt.reverse ? left > right : left < right;
        } else {
            const auto left = sort_field(a, opt.sort);
            const auto right = sort_field(b, opt.sort);
            if (left != right) return opt.reverse ? left > right : left < right;
        }
        return a.identity < b.identity;
    });
    if (opt.unique) {
        std::unordered_set<std::string> seen;
        std::vector<Record> unique_records;
        for (auto& record : records) {
            if (seen.insert(record.identity).second) {
                unique_records.push_back(std::move(record));
            }
        }
        records = std::move(unique_records);
    }
    if (opt.limit > 0 && records.size() > static_cast<unsigned>(opt.limit)) {
        records.resize(static_cast<std::size_t>(opt.limit));
    }
}

} // namespace netadmin
