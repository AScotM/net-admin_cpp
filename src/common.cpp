// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

const std::unordered_map<std::string, std::string> TCP_STATES{
    {"01", "ESTABLISHED"},
    {"02", "SYN_SENT"},
    {"03", "SYN_RECV"},
    {"04", "FIN_WAIT1"},
    {"05", "FIN_WAIT2"},
    {"06", "TIME_WAIT"},
    {"07", "CLOSE"},
    {"08", "CLOSE_WAIT"},
    {"09", "LAST_ACK"},
    {"0A", "LISTEN"},
    {"0B", "CLOSING"},
    {"0C", "NEW_SYN_RECV"}
};

std::string uppercase(std::string value) {
    std::transform(
        value.begin(),
        value.end(),
        value.begin(),
        [](unsigned char c) {
            return static_cast<char>(std::toupper(c));
        }
    );
    return value;
}

std::string lowercase(std::string value) {
    std::transform(
        value.begin(),
        value.end(),
        value.begin(),
        [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        }
    );
    return value;
}


std::string state_from_hex(const std::string& value) {
    const auto iterator = TCP_STATES.find(value);

    if (iterator == TCP_STATES.end()) {
        return "UNKNOWN";
    }

    return iterator->second;
}

std::string timestamp() {
    const auto now = std::chrono::system_clock::now();
    const auto raw_time =
        std::chrono::system_clock::to_time_t(now);

    std::tm local{};

    if (localtime_r(&raw_time, &local) == nullptr) {
        return "unknown";
    }

    std::ostringstream output;
    output << std::put_time(&local, "%F %T");

    return output.str();
}

std::string json_escape(const std::string& value) {
    std::ostringstream output;

    for (const unsigned char c : value) {
        switch (c) {
            case '"':
                output << "\\\"";
                break;
            case '\\':
                output << "\\\\";
                break;
            case '\b':
                output << "\\b";
                break;
            case '\f':
                output << "\\f";
                break;
            case '\n':
                output << "\\n";
                break;
            case '\r':
                output << "\\r";
                break;
            case '\t':
                output << "\\t";
                break;
            default:
                if (c < 0x20) {
                    output
                        << "\\u"
                        << std::hex
                        << std::setw(4)
                        << std::setfill('0')
                        << static_cast<int>(c)
                        << std::dec
                        << std::setfill(' ');
                } else {
                    output << static_cast<char>(c);
                }
        }
    }

    return output.str();
}

std::string endpoint(
    const std::string& address,
    std::uint16_t port
) {
    if (address.find(':') != std::string::npos) {
        return "[" + address + "]:" + std::to_string(port);
    }

    return address + ":" + std::to_string(port);
}

std::optional<std::uint64_t> number(
    std::string_view value,
    int base
) {
    std::uint64_t result = 0;
    const char* begin = value.data();
    const char* end = begin + value.size();
    const auto parsed = std::from_chars(begin, end, result, base);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        return std::nullopt;
    }
    return result;
}

std::optional<int> parse_integer(std::string_view value) {
    int result = 0;
    const auto parsed = std::from_chars(
        value.data(), value.data() + value.size(), result
    );
    if (parsed.ec != std::errc{} ||
        parsed.ptr != value.data() + value.size()) {
        return std::nullopt;
    }
    return result;
}

std::string identity(const Record& record) {
    const auto& c = record.connection;
    return c.protocol + "|" + c.local_address + "|" +
        std::to_string(c.local_port) + "|" + c.peer_address + "|" +
        std::to_string(c.peer_port) + "|" + std::to_string(c.inode);
}

bool loopback(const std::string& address) {
    return address == "::1" || address == "127.0.0.1" ||
        address.rfind("127.", 0) == 0;
}

bool unspecified(const std::string& address) {
    return address == "::" || address == "0.0.0.0";
}

bool contains(
    const std::string& haystack,
    const std::string& needle,
    bool sensitive
) {
    if (needle.empty()) {
        return true;
    }
    if (sensitive) {
        return haystack.find(needle) != std::string::npos;
    }
    return lowercase(haystack).find(lowercase(needle)) != std::string::npos;
}

std::string pid_list(const Record& record) {
    std::string result;
    for (std::size_t i = 0; i < record.pids.size(); ++i) {
        if (i != 0) result += ',';
        result += std::to_string(record.pids[i]);
    }
    return result;
}

} // namespace netadmin
