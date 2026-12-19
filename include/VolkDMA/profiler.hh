#pragma once

#include <cstdint>
#include <vector>

namespace volk::dma {

class IoContext;

} // namespace volk::dma

namespace volk::dma::profiler {

struct WaveSite {
    const char* function{};
    const char* file{};
    uint32_t line{};
    uint32_t waves{};
    uint32_t reads{};
    uint32_t deepest{};
};

struct Site {
    const char* function{};
    const char* file{};
    uint32_t line{};

    bool operator==(const Site&) const noexcept = default;
};

struct CriticalPath {
    Site pump;
    std::vector<Site> sites;

    bool operator==(const CriticalPath&) const noexcept = default;
};

struct WaveReport {
    Site pump;
    uint32_t waves{};
    uint32_t reads{};
    long long duration_us{};
    std::vector<uint32_t> reads_per_wave;
    std::vector<WaveSite> sites;
    std::vector<CriticalPath> critical_paths;
};

} // namespace volk::dma::profiler

#ifdef _DEBUG

#include <algorithm>
#include <atomic>
#include <chrono>
#include <format>
#include <functional>
#include <memory>
#include <mutex>
#include <ranges>
#include <source_location>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace volk::dma::profiler {

using Location = std::source_location;

struct Timing {
    std::string name;
    uint64_t calls{};
    double average_ms{};
    double worst_ms{};
};

inline std::atomic<bool> enabled{ false };

struct Cause {
    int32_t node = -1;
};

[[nodiscard]] constexpr std::string_view short_name(std::string_view signature) noexcept {
    constexpr std::string_view convention{ "__cdecl " };
    if (const size_t at = signature.find(convention); at != std::string_view::npos)
        signature.remove_prefix(at + convention.size());

    size_t end = signature.find('(');
    if (end != std::string_view::npos && signature.substr(0, end).ends_with("operator "))
        end = signature.find('(', end + 1);
    return signature.substr(0, end);
}

[[nodiscard]] inline std::string describe(const CriticalPath& path) {
    std::string text = std::format("{}:{} |", short_name(path.pump.function), path.pump.line);
    if (path.sites.empty()) return text + " another pump this frame";

    for (const auto& [i, site] : path.sites | std::views::enumerate)
        text += std::format("{} {}:{}", i ? " ->" : "", short_name(site.function), site.line);
    return text;
}

namespace detail {

struct Key {
    const char* function;
    const char* file;
    uint32_t line;
    bool operator==(const Key&) const noexcept = default;
};

struct KeyHash {
    size_t operator()(const Key& key) const noexcept {
        return (std::hash<const void*>{}(key.function) * 1099511628211ull + std::hash<const void*>{}(key.file)) * 1099511628211ull + key.line;
    }
};

struct Counters {
    const char* function{};
    const char* caller{};
    const char* origin{};
    uint32_t line{};
    uint64_t calls{};
    uint64_t total_us{};
    uint64_t worst_us{};
};

inline std::mutex counters_mutex;
inline std::unordered_map<Key, Counters, KeyHash> counters;

} // namespace detail

class Timed {
public:
    explicit Timed(Location caller = {}, Location origin = {}, Location self = Location::current()) noexcept : caller(caller), origin(origin), self(self) {}
    Timed(const Timed&) = delete;
    Timed& operator=(const Timed&) = delete;

    ~Timed() {
        if (!enabled.load(std::memory_order_relaxed)) return;

        const auto elapsed = std::chrono::steady_clock::now() - start;
        const auto us = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count());

        const bool has_caller = caller.line() != 0;
        const bool has_origin = origin.line() != 0;
        const Location& site = has_origin ? origin : has_caller ? caller : self;

        const std::scoped_lock lock{ detail::counters_mutex };
        detail::Counters& counters = detail::counters[{ self.function_name(), site.file_name(), site.line() }];
        if (!counters.function) {
            counters.function = self.function_name();
            counters.line = site.line();
            if (has_caller) counters.caller = caller.function_name();
            if (has_origin) counters.origin = origin.function_name();
        }
        ++counters.calls;
        counters.total_us += us;
        if (us > counters.worst_us) counters.worst_us = us;
    }

private:
    Location caller;
    Location origin;
    Location self;
    std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
};

inline void reset() {
    const std::scoped_lock lock{ detail::counters_mutex };
    detail::counters.clear();
}

[[nodiscard]] inline std::vector<Timing> drain() {
    std::vector<Timing> timings;
    {
        const std::scoped_lock lock{ detail::counters_mutex };

        timings.reserve(detail::counters.size());
        for (const auto& [key, counters] : detail::counters) {
            std::string name{ short_name(counters.function) };
            if (counters.caller && counters.origin)
                name += std::format(" ({} < {}:{})", short_name(counters.caller), short_name(counters.origin), counters.line);
            else if (counters.caller)
                name += std::format(" ({}:{})", short_name(counters.caller), counters.line);

            timings.push_back({
                .name = std::move(name),
                .calls = counters.calls,
                .average_ms = counters.total_us / 1000.0 / counters.calls,
                .worst_ms = counters.worst_us / 1000.0,
            });
        }
        detail::counters.clear();
    }
    std::ranges::sort(timings, {}, &Timing::name);
    return timings;
}

class WaveRecorder {
public:
    [[nodiscard]] std::vector<WaveReport> drain() noexcept { return std::exchange(reports, {}); }

private:
    friend class volk::dma::IoContext;

    Cause record(const Location& loc, uint32_t reads) {
        if (reads == 0 || !enabled.load(std::memory_order_relaxed)) return {};

        if (reads_per_wave.size() <= wave)
            reads_per_wave.resize(wave + 1);
        reads_per_wave[wave] += reads;

        auto& entry = sites[{ loc.file_name(), loc.line() }];
        if (!entry.function) {
            entry.function = loc.function_name();
            entry.file = loc.file_name();
            entry.line = loc.line();
        }
        entry.reads += reads;
        entry.deepest = wave;
        if (entry.last_seen != wave) {
            entry.last_seen = wave;
            ++entry.waves;
        }

        nodes.push_back({ .site = { loc.function_name(), loc.file_name(), loc.line() }, .wave = wave, .cause = resuming });
        return { static_cast<int32_t>(nodes.size() - 1) };
    }

    void resume(Cause cause) noexcept { resuming = cause.node; }

    void pump_enter(const Location& caller) {
        started = std::chrono::steady_clock::now();
        pump = { caller.function_name(), caller.file_name(), caller.line() };
    }

    void wave_fired() noexcept { ++wave; }

    void pump_exit() {
        if (!sites.empty() && enabled.load(std::memory_order_relaxed)) {
            WaveReport report{
                .pump = pump,
                .waves = wave,
                .duration_us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started).count(),
                .reads_per_wave = std::move(reads_per_wave),
            };

            report.sites.reserve(sites.size());
            for (const auto& [key, entry] : sites) {
                report.reads += entry.reads;
                report.sites.push_back(entry);
            }
            std::ranges::sort(report.sites, std::greater{}, &WaveSite::waves);
            report.critical_paths = critical_paths();

            reports.push_back(std::move(report));
        }

        wave = 0;
        reads_per_wave.clear();
        sites.clear();
        nodes.clear();
        resuming = -1;
    }

    [[nodiscard]] std::vector<CriticalPath> critical_paths() const {
        std::vector<CriticalPath> paths;
        if (wave < 2) return paths;

        for (const Node& deepest : nodes | std::views::filter([&](const Node& node) { return node.wave == wave - 1; })) {
            CriticalPath path{ .pump = pump };
            for (const Node* node = &deepest;; node = &nodes[static_cast<size_t>(node->cause)]) {
                path.sites.push_back(node->site);
                if (node->cause < 0) break;
            }
            std::ranges::reverse(path.sites);

            if (!std::ranges::contains(paths, path)) paths.push_back(std::move(path));
        }
        return paths;
    }

    struct Key {
        const char* file;
        uint32_t line;
        bool operator==(const Key&) const noexcept = default;
    };

    struct KeyHash {
        size_t operator()(const Key& key) const noexcept {
            return std::hash<const void*>{}(key.file) * 1099511628211ull + key.line;
        }
    };

    struct Entry : WaveSite {
        uint32_t last_seen = UINT32_MAX;
    };

    struct Node {
        Site site;
        uint32_t wave{};
        int32_t cause = -1;
    };

    Site pump;
    uint32_t wave = 0;
    std::vector<Node> nodes;
    int32_t resuming = -1;
    std::vector<uint32_t> reads_per_wave;
    std::unordered_map<Key, Entry, KeyHash> sites;
    std::chrono::steady_clock::time_point started;
    std::vector<WaveReport> reports;
};

struct PathCount {
    CriticalPath path;
    uint64_t frames{};
};

struct IntervalReport {
    uint64_t frames{};
    double waves_per_frame{};
    double multi_wave_percent{};
    uint32_t worst_waves{};
    uint64_t multi_wave_frames{};
    std::vector<PathCount> critical_paths;
    std::vector<Timing> ops;

    [[nodiscard]] double ms_per_frame(const Timing& timing) const noexcept {
        return frames ? timing.calls * timing.average_ms / frames : 0.0;
    }
};

class FrameStats {
public:
    explicit FrameStats(std::chrono::seconds interval_length = std::chrono::seconds{ 5 }) : length(interval_length) {}

    FrameStats(const FrameStats&) = delete;
    FrameStats& operator=(const FrameStats&) = delete;

    void skip_frame(std::vector<WaveReport> pumps);
    void end_frame(std::vector<WaveReport> pumps);

    void reset_peak() noexcept { peak_reset_requested.store(true, std::memory_order_relaxed); }

    [[nodiscard]] std::shared_ptr<const WaveReport> last() const noexcept { return last_report.load(std::memory_order_acquire); }
    [[nodiscard]] std::shared_ptr<const WaveReport> peak() const noexcept { return peak_report.load(std::memory_order_acquire); }
    [[nodiscard]] std::shared_ptr<const IntervalReport> interval() const noexcept { return interval_report.load(std::memory_order_acquire); }
    [[nodiscard]] std::chrono::seconds interval_length() const noexcept { return length; }

private:
    struct PathHash {
        size_t operator()(const CriticalPath& path) const noexcept {
            const auto mix = [](size_t hash, const Site& site) {
                return ((hash * 1099511628211ull + std::hash<const void*>{}(site.function)) * 1099511628211ull + std::hash<const void*>{}(site.file)) * 1099511628211ull + site.line;
            };
            return std::ranges::fold_left(path.sites, mix(0, path.pump), mix);
        }
    };

    void publish(std::vector<WaveReport>& pumps);
    void count_paths(const std::vector<WaveReport>& pumps);

    const std::chrono::seconds length;

    std::atomic<bool> peak_reset_requested{ false };
    std::atomic<std::shared_ptr<const WaveReport>> last_report{ std::make_shared<const WaveReport>() };
    std::atomic<std::shared_ptr<const WaveReport>> peak_report{ std::make_shared<const WaveReport>() };
    std::atomic<std::shared_ptr<const IntervalReport>> interval_report{ std::make_shared<const IntervalReport>() };

    uint32_t peak_waves = 0;
    uint64_t frames = 0;
    uint64_t waves = 0;
    uint64_t multi_wave_frames = 0;
    uint32_t worst_waves = 0;
    std::unordered_map<CriticalPath, uint64_t, PathHash> path_frames;
    std::chrono::steady_clock::time_point interval_end{};
};

} // namespace volk::dma::profiler

#else

#include <chrono>

namespace volk::dma::profiler {

struct Location {
    [[nodiscard]] static consteval Location current() noexcept { return {}; }
};

struct Cause {};

class Timed {
public:
    explicit Timed(Location = {}, Location = {}) noexcept {}
    ~Timed() {}
};

class WaveRecorder {
public:
    [[nodiscard]] std::vector<WaveReport> drain() noexcept { return {}; }

private:
    friend class volk::dma::IoContext;

    Cause record(const Location&, uint32_t) noexcept { return {}; }
    void resume(Cause) noexcept {}
    void pump_enter(const Location&) noexcept {}
    void wave_fired() noexcept {}
    void pump_exit() noexcept {}
};

class FrameStats {
public:
    explicit FrameStats(std::chrono::seconds = std::chrono::seconds{ 5 }) noexcept {}

    void skip_frame(std::vector<WaveReport>) noexcept {}
    void end_frame(std::vector<WaveReport>) noexcept {}
};

} // namespace volk::dma::profiler

#endif
