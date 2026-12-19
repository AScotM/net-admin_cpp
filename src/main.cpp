// SPDX-License-Identifier: GPL-3.0-only
#include "monitor.hpp"

namespace netadmin {

std::atomic<bool> running{true};

void signal_handler(int) {
    running.store(false, std::memory_order_relaxed);
}

void sleep(int milliseconds) {
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(milliseconds);
    while (running.load(std::memory_order_relaxed)) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        std::this_thread::sleep_for(std::min(remaining, std::chrono::milliseconds(100)));
    }
}

int run_monitor(int argc, char* argv[]) {
    auto opt = parse_options(argc, argv);
    std::ofstream output_file;
    std::ostream* output = &std::cout;
    std::optional<Snapshot> previous;
    int iterations = 0;
    while (running.load(std::memory_order_relaxed)) {
        auto snapshot = capture(opt);
        update_history(snapshot, previous ? &*previous : nullptr);
        if (iterations && opt.format == "csv") opt.show_header = false;
        std::optional<Delta> delta;
        std::vector<Record> records;
        if (opt.changes && previous) {
            delta = compare(*previous, snapshot);
            records = delta_records(*delta);
        } else if (!opt.delta_only) {
            records = snapshot.records;
        }
        sort_records(records, opt);
        const auto text = render(records, snapshot, opt, delta);
        // Open only after the first snapshot has been collected and rendered.
        if (!opt.output_path.empty() && !output_file.is_open()) {
            output_file.open(opt.output_path, std::ios::out | std::ios::trunc);
            if (!output_file) {
                throw std::runtime_error("Cannot open output: " + opt.output_path);
            }
            output = &output_file;
        }
        *output << text;
        output->flush();

        if (!*output) throw std::runtime_error("Failed to write snapshot");
        previous = std::move(snapshot);
        ++iterations;
        if (opt.once || (opt.count > 0 && iterations >= opt.count)) break;
        sleep(opt.interval_ms);
    }

    if (output_file.is_open()) {
        output_file.close();
        if (!output_file) throw std::runtime_error("Failed to close output file");
    }
    return EXIT_SUCCESS;
}

} // namespace netadmin

int main(int argc, char* argv[]) {
    try {
        std::signal(SIGINT, netadmin::signal_handler);
        std::signal(SIGTERM, netadmin::signal_handler);
        return netadmin::run_monitor(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
