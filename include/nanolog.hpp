#pragma once
#define NANOLOG_VERSION_MAJOR 2
#define NANOLOG_VERSION_MINOR 1
#define NANOLOG_VERSION_PATCH 0
#define NANOLOG_VERSION "2.1.0"

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#ifndef NANOLOG_HAS_STD_FORMAT
#ifdef __has_include
#if __has_include(<format>)
#include <format>
#if defined(__cpp_lib_format) && __cpp_lib_format >= 202106L
#define NANOLOG_HAS_STD_FORMAT 1
#endif
#endif
#endif
#ifndef NANOLOG_HAS_STD_FORMAT
#define NANOLOG_HAS_STD_FORMAT 0
#endif
#elif NANOLOG_HAS_STD_FORMAT
#include <format>
#endif
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#ifdef _MSC_VER
#include <share.h>
#include <wchar.h>
#endif
#ifdef __linux__
#include <sys/syscall.h>
#ifdef __GLIBC__
extern "C" long syscall(long, ...) noexcept;
#else
extern "C" long syscall(long, ...);
#endif
#endif
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#define NANOLOG_LEVEL_DEBUG 0
#define NANOLOG_LEVEL_INFO 1
#define NANOLOG_LEVEL_WARN 2
#define NANOLOG_LEVEL_ERR 3
#define NANOLOG_LEVEL_OFF 4

#ifndef NANOLOG_ACTIVE_LEVEL
#define NANOLOG_ACTIVE_LEVEL NANOLOG_LEVEL_DEBUG
#endif

namespace nanolog {

enum class LogLevel : uint8_t {
    DEBUG = NANOLOG_LEVEL_DEBUG,
    INFO = NANOLOG_LEVEL_INFO,
    WARN = NANOLOG_LEVEL_WARN,
    ERR = NANOLOG_LEVEL_ERR
};

enum class OverflowPolicy : uint8_t { DROP, BLOCK };

// 热路径栈上缓冲大小与动态扩容最大单条日志长度
constexpr size_t MAX_LOG_LINE_SIZE = 512;
constexpr size_t MAX_DYNAMIC_LOG_LINE_SIZE = 64 * 1024;

namespace detail {

inline constexpr size_t kCacheLineSize = 64;

consteval const char *extract_file_name(const char *path) {
    if (!path) return "";
    std::string_view sv(path);
    auto pos = sv.find_last_of("\\/");
    return (pos == std::string_view::npos) ? path : path + pos + 1;
}

using DecodeFn = void (*)(std::string &out, const char *p, const char *end, const char *fmt);

struct LogSite {
    const char *file;
    const char *func;
    uint32_t line;
    LogLevel level;
    const char *fmt;
    DecodeFn decode;
};

struct LogHeader {
    int64_t ts_ns;
    const LogSite *site;
};
static_assert(sizeof(LogHeader) <= MAX_LOG_LINE_SIZE, "MAX_LOG_LINE_SIZE is too small for log header");

inline void write_log_header(char *dst, const LogSite *site) {
    const LogHeader hdr{
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count(),
        site};
    std::memcpy(dst, &hdr, sizeof(hdr));
}

class TimestampCache {
   public:
    TimestampCache() = default;

    void append(std::string &out, int64_t ts_ns) {
        int64_t sec = 0;
        uint32_t ns = split_ns(ts_ns, sec);
        ensure_cached(sec);

        // "[YYYY-MM-DD HH:MM:SS." (21 chars) + 9 digits + ']' = 31 chars
        char ts[31];
        std::memcpy(ts, m_prefix, 21);
        for (int i = 8; i >= 0; --i) {
            ts[21 + i] = static_cast<char>('0' + (ns % 10));
            ns /= 10;
        }
        ts[30] = ']';
        out.append(ts, sizeof(ts));
    }

    std::string_view date_for(int64_t ts_ns) {
        int64_t sec = 0;
        (void)split_ns(ts_ns, sec);
        ensure_cached(sec);
        return std::string_view(m_prefix + 1, 10);
    }

   private:
    static uint32_t split_ns(int64_t ts_ns, int64_t &sec) {
        sec = ts_ns / 1'000'000'000LL;
        int64_t nsec = ts_ns % 1'000'000'000LL;
        if (nsec < 0) {
            --sec;
            nsec += 1'000'000'000LL;
        }
        return static_cast<uint32_t>(nsec);
    }

    static bool to_local_tm(std::time_t t, std::tm &out) {
#if defined(_WIN32)
        return ::localtime_s(&out, &t) == 0;
#else
        return ::localtime_r(&t, &out) != nullptr;
#endif
    }

    void ensure_cached(int64_t sec) {
        if (!m_has_cached || sec != m_cached_sec) [[unlikely]] {
            update_cache(sec);
        }
    }

    void update_cache(int64_t sec) {
        std::tm tm_buf{};
        const std::time_t t = static_cast<std::time_t>(sec);
        bool ok = (static_cast<int64_t>(t) == sec) && to_local_tm(t, tm_buf);
        const int y = ok ? (tm_buf.tm_year + 1900) : 0;
        const int mo = ok ? (tm_buf.tm_mon + 1) : 0;
        const int d = ok ? tm_buf.tm_mday : 0;
        const int h = ok ? tm_buf.tm_hour : 0;
        const int mi = ok ? tm_buf.tm_min : 0;
        const int s = ok ? tm_buf.tm_sec : 0;
        ok = ok && y >= 0 && y <= 9999 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 &&
             h >= 0 && h <= 23 && mi >= 0 && mi <= 59 && s >= 0 && s <= 60;

        if (!ok) {
            std::memcpy(m_prefix, "[0000-00-00 00:00:00.", 21);
        } else {
            auto put2 = [](char *dst, int v) {
                dst[0] = static_cast<char>('0' + (v / 10));
                dst[1] = static_cast<char>('0' + (v % 10));
            };
            m_prefix[0] = '[';
            put2(m_prefix + 1, y / 100);
            put2(m_prefix + 3, y % 100);
            m_prefix[5] = '-';
            put2(m_prefix + 6, mo);
            m_prefix[8] = '-';
            put2(m_prefix + 9, d);
            m_prefix[11] = ' ';
            put2(m_prefix + 12, h);
            m_prefix[14] = ':';
            put2(m_prefix + 15, mi);
            m_prefix[17] = ':';
            put2(m_prefix + 18, s);
            m_prefix[20] = '.';
        }
        m_cached_sec = sec;
        m_has_cached = true;
    }

    int64_t m_cached_sec = 0;
    char m_prefix[24]{};
    bool m_has_cached = false;
};

template <typename T>
inline void append_arithmetic(std::string &out, T val) {
    char tmp[64];
    auto [ptr, ec] = std::to_chars(tmp, tmp + sizeof(tmp), val);
    if (ec == std::errc{}) {
        out.append(tmp, static_cast<size_t>(ptr - tmp));
    }
}

inline size_t write_len_prefixed_str(char *dst, size_t avail, std::string_view sv) {
    constexpr size_t kMeta = sizeof(uint16_t);
    if (avail < kMeta) return 0;
    const size_t max_chars = avail - kMeta;
    if (sv.size() <= max_chars) {
        const uint16_t len = static_cast<uint16_t>(sv.size());
        std::memcpy(dst, &len, kMeta);
        if (len > 0) std::memcpy(dst + kMeta, sv.data(), len);
        return kMeta + len;
    }
    const uint16_t len = static_cast<uint16_t>(max_chars);
    std::memcpy(dst, &len, kMeta);
    if (max_chars >= 3) {
        const size_t prefix = max_chars - 3;
        if (prefix > 0) std::memcpy(dst + kMeta, sv.data(), prefix);
        std::memcpy(dst + kMeta + prefix, "...", 3);
    } else if (max_chars > 0) {
        std::memcpy(dst + kMeta, sv.data(), max_chars);
    }
    return kMeta + max_chars;
}

#if NANOLOG_HAS_STD_FORMAT
template <typename T>
struct FmtArgTraits {
    using Decayed = std::decay_t<T>;
    static constexpr bool is_string =
        std::is_same_v<Decayed, const char *> ||
        std::is_same_v<Decayed, char *> ||
        std::is_same_v<Decayed, std::string> ||
        std::is_same_v<Decayed, std::string_view>;
    static constexpr bool is_ptr =
        std::is_same_v<Decayed, std::nullptr_t> ||
        (std::is_pointer_v<Decayed> && !is_string);
    using Stored = std::conditional_t<is_string, std::string_view,
                   std::conditional_t<is_ptr, const void *, Decayed>>;
};

template <typename T>
using decoded_arg_t = typename FmtArgTraits<T>::Stored;

template <typename... Args>
consteval void validate_fmt(std::format_string<decoded_arg_t<Args>...>) {}

template <typename T>
inline auto normalize_fmt_arg(const T &arg) {
    using Traits = FmtArgTraits<T>;
    using Decayed = typename Traits::Decayed;
    if constexpr (Traits::is_string) {
        if constexpr (std::is_array_v<T>) {
            return std::string_view(arg);
        } else if constexpr (std::is_same_v<Decayed, const char *> || std::is_same_v<Decayed, char *>) {
            const char *p = arg;
            return p ? std::string_view(p) : std::string_view("(null)");
        } else {
            return std::string_view(arg);
        }
    } else if constexpr (Traits::is_ptr) {
        return static_cast<const void *>(arg);
    } else {
        static_assert(std::is_trivially_copyable_v<Decayed>,
                      "LOG_*_FMT argument must be trivially copyable or string");
        return arg;
    }
}

template <typename Norm>
inline size_t fmt_encoded_size(const Norm &val) {
    if constexpr (std::is_same_v<Norm, std::string_view>) {
        return sizeof(uint16_t) + std::min<size_t>(val.size(), 0xFFFFu);
    } else {
        return sizeof(Norm);
    }
}

template <typename Norm>
inline void write_fmt_norm(char *&dst, const char *end, const Norm &val) {
    const size_t avail = static_cast<size_t>(end - dst);
    if constexpr (std::is_same_v<Norm, std::string_view>) {
        dst += write_len_prefixed_str(dst, avail, val);
    } else if (avail >= sizeof(Norm)) {
        std::memcpy(dst, &val, sizeof(Norm));
        dst += sizeof(Norm);
    }
}

template <typename T>
inline T decode_fmt_one(const char *&p, const char *end) {
    if constexpr (std::is_same_v<T, std::string_view>) {
        if (static_cast<size_t>(end - p) < sizeof(uint16_t)) {
            p = end;
            return {};
        }
        uint16_t len = 0;
        std::memcpy(&len, p, sizeof(uint16_t));
        p += sizeof(uint16_t);
        const size_t avail = static_cast<size_t>(end - p);
        const size_t n = std::min<size_t>(len, avail);
        std::string_view sv(p, n);
        p += n;
        return sv;
    } else {
        T val{};
        if (static_cast<size_t>(end - p) >= sizeof(T)) {
            std::memcpy(&val, p, sizeof(T));
            p += sizeof(T);
        } else {
            p = end;
        }
        return val;
    }
}

template <typename... Stored>
inline void decode_fmt_args(std::string &out, const char *p, const char *end, const char *fmt) {
    if (!fmt) return;
    if constexpr (sizeof...(Stored) == 0) {
        (void)p;
        (void)end;
        std::vformat_to(std::back_inserter(out), fmt, std::make_format_args());
    } else {
        std::tuple<Stored...> vals{decode_fmt_one<Stored>(p, end)...};
        std::apply(
            [&](const auto &...a) {
                std::vformat_to(std::back_inserter(out), fmt, std::make_format_args(a...));
            },
            vals);
    }
}
#endif

class SPSCVarQueueHeap {
   public:
    struct MsgHeader {
        uint32_t size;  // 整个消息的大小（含 header）；0=空，1=回绕哨兵
    };

    static constexpr uint32_t BLK_SIZE = sizeof(MsgHeader);

    explicit SPSCVarQueueHeap(uint32_t buffer_bytes) {
        blk_cnt = std::max<uint32_t>(buffer_bytes / BLK_SIZE, 2);
        const size_t alloc_size = static_cast<size_t>(blk_cnt) * sizeof(MsgHeader);
        blk = static_cast<MsgHeader *>(::operator new(alloc_size, std::align_val_t(kCacheLineSize)));
        blk[0].size = 0;
        p.free_write_cnt_cache = blk_cnt;
    }

    ~SPSCVarQueueHeap() {
        if (blk) {
            ::operator delete(blk, static_cast<size_t>(blk_cnt) * sizeof(MsgHeader), std::align_val_t(kCacheLineSize));
        }
    }

    SPSCVarQueueHeap(const SPSCVarQueueHeap &) = delete;
    SPSCVarQueueHeap &operator=(const SPSCVarQueueHeap &) = delete;

    [[nodiscard]] char *reserve(uint32_t max_data_size) {
        MsgHeader *h = alloc(max_data_size);
        return h ? reinterpret_cast<char *>(h) + sizeof(MsgHeader) : nullptr;
    }

    void commit(uint32_t actual_data_size) {
        const uint32_t total_size = actual_data_size + static_cast<uint32_t>(sizeof(MsgHeader));
        p.pending_size = total_size;
        p.pending_blk_sz = (total_size + BLK_SIZE - 1) / BLK_SIZE;
        push();
    }

    [[nodiscard]] MsgHeader *front() {
        uint32_t s = std::atomic_ref<uint32_t>(blk[c.read_idx_cache].size).load(std::memory_order_acquire);
        if (s == 1) {
            c.read_idx_cache = 0;
            s = std::atomic_ref<uint32_t>(blk[0].size).load(std::memory_order_acquire);
        }
        return (s == 0) ? nullptr : &blk[c.read_idx_cache];
    }

    void pop_relaxed() {
        const uint32_t s = std::atomic_ref<uint32_t>(blk[c.read_idx_cache].size).load(std::memory_order_relaxed);
        c.read_idx_cache += (s + BLK_SIZE - 1) / BLK_SIZE;
        if (c.read_idx_cache >= blk_cnt) c.read_idx_cache = 0;
    }

    void commit_read() {
        c_shared.read_idx.store(c.read_idx_cache, std::memory_order_release);
    }

    uint32_t max_payload_size() const {
        if (blk_cnt <= 2) return 0;
        const uint32_t max_blks = blk_cnt / 2 - 1;
        if (max_blks == 0) return 0;
        const uint32_t bytes = max_blks * BLK_SIZE;
        return (bytes > sizeof(MsgHeader)) ? (bytes - static_cast<uint32_t>(sizeof(MsgHeader))) : 0;
    }

   private:
    [[nodiscard]] MsgHeader *alloc(uint32_t data_size) {
        if (data_size > std::numeric_limits<uint32_t>::max() - sizeof(MsgHeader) - (BLK_SIZE - 1)) {
            return nullptr;
        }
        const uint32_t total_size = data_size + static_cast<uint32_t>(sizeof(MsgHeader));
        const uint32_t blk_needed = (total_size + BLK_SIZE - 1) / BLK_SIZE;

        if (blk_needed >= p.free_write_cnt_cache) {
            const uint32_t r_idx = c_shared.read_idx.load(std::memory_order_acquire);
            if (r_idx <= p.write_idx_cache) {
                p.free_write_cnt_cache = blk_cnt - p.write_idx_cache;
                if (blk_needed >= p.free_write_cnt_cache) {
                    if (r_idx > blk_needed) {
                        std::atomic_ref<uint32_t>(blk[0].size).store(0, std::memory_order_relaxed);
                        std::atomic_ref<uint32_t>(blk[p.write_idx_cache].size).store(1, std::memory_order_release);
                        p.write_idx_cache = 0;
                        p.free_write_cnt_cache = r_idx;
                    } else {
                        return nullptr;
                    }
                }
            } else {
                p.free_write_cnt_cache = r_idx - p.write_idx_cache;
            }
            if (p.free_write_cnt_cache <= blk_needed) return nullptr;
        }

        p.pending_size = total_size;
        p.pending_blk_sz = blk_needed;
        return &blk[p.write_idx_cache];
    }

    void push() {
        MsgHeader &current_msg = blk[p.write_idx_cache];
        const uint32_t next_idx = p.write_idx_cache + p.pending_blk_sz;
        if (next_idx < blk_cnt) {
            std::atomic_ref<uint32_t>(blk[next_idx].size).store(0, std::memory_order_relaxed);
        }
        std::atomic_ref<uint32_t>(current_msg.size).store(p.pending_size, std::memory_order_release);
        p.write_idx_cache = (next_idx == blk_cnt) ? 0 : next_idx;
        p.free_write_cnt_cache -= p.pending_blk_sz;
    }

    MsgHeader *blk = nullptr;
    uint32_t blk_cnt = 0;

    struct {
        uint32_t write_idx_cache = 0;
        uint32_t free_write_cnt_cache = 0;
        uint32_t pending_size = 0;
        uint32_t pending_blk_sz = 0;
    } p;

    struct alignas(kCacheLineSize) {
        std::atomic<uint32_t> read_idx{0};
    } c_shared;

    struct {
        uint32_t read_idx_cache = 0;
    } c;
};

inline std::string format_os_tid() {
    char buf[32];
    auto to_dec = [&buf](auto val) -> std::string {
        auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), val);
        return (ec == std::errc{}) ? std::string(buf, static_cast<size_t>(ptr - buf)) : std::string{};
    };
#if defined(__linux__) && defined(SYS_gettid)
    if (const long tid = ::syscall(SYS_gettid); tid > 0) {
        if (auto s = to_dec(tid); !s.empty()) return s;
    }
#endif
    const auto id = std::this_thread::get_id();
    if constexpr (std::is_trivially_copyable_v<std::thread::id> && sizeof(id) == sizeof(uint64_t)) {
        uint64_t raw = 0;
        std::memcpy(&raw, &id, sizeof(raw));
        if (auto s = to_dec(raw); !s.empty()) return s;
    } else if constexpr (std::is_trivially_copyable_v<std::thread::id> && sizeof(id) == sizeof(uint32_t)) {
        uint32_t raw = 0;
        std::memcpy(&raw, &id, sizeof(raw));
        if (auto s = to_dec(raw); !s.empty()) return s;
    }
    auto s = to_dec(std::hash<std::thread::id>{}(id));
    return s.empty() ? std::string("0") : s;
}

struct ThreadQueue {
    ThreadQueue(uint32_t bytes, std::string initial_name)
        : ring(bytes), tid_str(initial_name.empty() ? format_os_tid() : std::move(initial_name)) {}

    void set_name(std::string_view name) {
        std::lock_guard<std::mutex> lock(name_mutex);
        pending_name = name.empty() ? format_os_tid() : std::string(name);
        name_dirty.store(true, std::memory_order_release);
    }

    void sync_name() {
        if (!name_dirty.load(std::memory_order_acquire)) [[likely]] return;
        std::lock_guard<std::mutex> lock(name_mutex);
        if (name_dirty.load(std::memory_order_relaxed)) {
            tid_str = std::move(pending_name);
            name_dirty.store(false, std::memory_order_release);
        }
    }

    SPSCVarQueueHeap ring;
    std::string tid_str;
    std::mutex name_mutex;
    std::string pending_name;
    alignas(kCacheLineSize) std::atomic<bool> name_dirty{false};
    alignas(kCacheLineSize) std::atomic<bool> detached{false};
};

// --- 日志行构建器 (栈上缓冲，天然支持嵌套重入与异常安全) ---
class NanoLogLine {
   public:
    using SupportedTypes = std::tuple<bool,
                                      uint8_t,
                                      uint16_t,
                                      uint32_t,
                                      uint64_t,
                                      int8_t,
                                      int16_t,
                                      int32_t,
                                      int64_t,
                                      float,
                                      double,
                                      char,
                                      const void *,
                                      const char *>;

    explicit NanoLogLine(const LogSite *site) : m_bytes_used(sizeof(LogHeader)) {
        write_log_header(m_buf, site);
    }

    NanoLogLine(const NanoLogLine &) = delete;
    NanoLogLine &operator=(const NanoLogLine &) = delete;

    NanoLogLine &operator<<(bool arg) { encode_with_id<bool>(arg); return *this; }
    NanoLogLine &operator<<(char arg) { encode_with_id<char>(arg); return *this; }

    template <typename T>
        requires(std::is_integral_v<T> && !std::is_same_v<T, bool> && !std::is_same_v<T, char>)
    NanoLogLine &operator<<(T arg) {
        if constexpr (std::is_signed_v<T>) {
            if constexpr (sizeof(T) == 1) encode_with_id<int8_t>(static_cast<int8_t>(arg));
            else if constexpr (sizeof(T) == 2) encode_with_id<int16_t>(static_cast<int16_t>(arg));
            else if constexpr (sizeof(T) == 4) encode_with_id<int32_t>(static_cast<int32_t>(arg));
            else encode_with_id<int64_t>(static_cast<int64_t>(arg));
        } else {
            if constexpr (sizeof(T) == 1) encode_with_id<uint8_t>(static_cast<uint8_t>(arg));
            else if constexpr (sizeof(T) == 2) encode_with_id<uint16_t>(static_cast<uint16_t>(arg));
            else if constexpr (sizeof(T) == 4) encode_with_id<uint32_t>(static_cast<uint32_t>(arg));
            else encode_with_id<uint64_t>(static_cast<uint64_t>(arg));
        }
        return *this;
    }

    NanoLogLine &operator<<(float arg) { encode_with_id<float>(arg); return *this; }
    NanoLogLine &operator<<(double arg) { encode_with_id<double>(arg); return *this; }
    NanoLogLine &operator<<(long double arg) { encode_with_id<double>(static_cast<double>(arg)); return *this; }
    NanoLogLine &operator<<(const void *arg) { encode_with_id<const void *>(arg); return *this; }
    NanoLogLine &operator<<(std::nullptr_t) { encode_string("nullptr"); return *this; }
    NanoLogLine &operator<<(std::string_view arg) { encode_string(arg); return *this; }
    NanoLogLine &operator<<(const std::string &arg) { encode_string(arg); return *this; }
    NanoLogLine &operator<<(const char *arg) { encode_string(arg ? std::string_view(arg) : std::string_view("(null)")); return *this; }
    NanoLogLine &operator<<(char *arg) { encode_string(arg ? std::string_view(arg) : std::string_view("(null)")); return *this; }

    const char *buffer() const { return m_buf; }
    size_t bytes_used() const { return m_bytes_used; }

    static void decode_stream_args(std::string &out, const char *b, const char *end, const char * /*fmt*/) {
        while (b < end) {
            const uint8_t id = static_cast<uint8_t>(*b++);
            b = dispatch_decode(id, b, end, out);
        }
    }

    static void format_to(std::string &out,
                          TimestampCache &ts_cache,
                          std::string_view tid_str,
                          const char *start,
                          size_t len) {
        if (!start || len < sizeof(LogHeader)) return;
        LogHeader hdr{};
        std::memcpy(&hdr, start, sizeof(hdr));
        const char *b = start + sizeof(hdr);
        const char *end = start + len;

        ts_cache.append(out, hdr.ts_ns);

        static constexpr const char *level_strs[] = {"DEBUG", "INFO", "WARN", "ERR"};
        const size_t lvl_idx = hdr.site ? static_cast<size_t>(hdr.site->level) : 99;
        const char *lvl_str = (lvl_idx < std::size(level_strs)) ? level_strs[lvl_idx] : "UNKN";
        const char *file = (hdr.site && hdr.site->file) ? hdr.site->file : "?";
        const char *func = (hdr.site && hdr.site->func) ? hdr.site->func : "?";
        const uint32_t line = hdr.site ? hdr.site->line : 0;

        out.push_back('[');
        out.append(lvl_str);
        out.append("][", 2);
        out.append(tid_str);
        out.append("][", 2);
        out.append(file);
        out.push_back(':');
        out.append(func);
        out.push_back(':');
        append_arithmetic(out, line);
        out.append("] ", 2);

        if (hdr.site && hdr.site->decode) {
            hdr.site->decode(out, b, end, hdr.site->fmt);
        }
        out.push_back('\n');
    }

   private:
    size_t m_bytes_used = 0;
    size_t m_cap = MAX_LOG_LINE_SIZE;
    std::unique_ptr<char[]> m_heap_buf;
    char *m_buf = m_stack_buf;
    char m_stack_buf[MAX_LOG_LINE_SIZE];

    template <typename T>
    static constexpr uint8_t get_type_id() {
        constexpr uint8_t id = []<size_t... I>(std::index_sequence<I...>) {
            uint8_t index = static_cast<uint8_t>(sizeof...(I));
            (void)((std::is_same_v<T, std::tuple_element_t<I, SupportedTypes>> ? (index = static_cast<uint8_t>(I), true) : false) || ...);
            return index;
        }(std::make_index_sequence<std::tuple_size_v<SupportedTypes>>{});
        static_assert(id < std::tuple_size_v<SupportedTypes>, "Unsupported type in NanoLogLine");
        return id;
    }

    template <typename T>
    void encode_with_id(T arg) {
        if (!ensure_space(sizeof(T) + 1)) return;
        *reinterpret_cast<uint8_t *>(curr()) = get_type_id<T>();
        m_bytes_used++;
        std::memcpy(curr(), &arg, sizeof(T));
        m_bytes_used += sizeof(T);
    }

    void encode_string(std::string_view sv) {
        constexpr size_t kStrMetaSize = 1 + sizeof(uint16_t);
        (void)ensure_space(kStrMetaSize + sv.size());
        if (m_bytes_used + kStrMetaSize > m_cap) return;
        *reinterpret_cast<uint8_t *>(curr()) = get_type_id<const char *>();
        m_bytes_used++;
        m_bytes_used += write_len_prefixed_str(curr(), m_cap - m_bytes_used, sv);
    }

    bool ensure_space(size_t needed) {
        if (m_bytes_used + needed <= m_cap) [[likely]] return true;
        if (m_cap >= MAX_DYNAMIC_LOG_LINE_SIZE) return false;

        const size_t target = std::min(std::max(m_cap * 2, m_bytes_used + needed), MAX_DYNAMIC_LOG_LINE_SIZE);
        auto next = std::make_unique<char[]>(target);
        std::memcpy(next.get(), m_buf, m_bytes_used);
        m_heap_buf = std::move(next);
        m_buf = m_heap_buf.get();
        m_cap = target;
        return m_bytes_used + needed <= m_cap;
    }

    char *curr() { return m_buf + m_bytes_used; }

    template <size_t I>
    static const char *decode_element(const char *p, const char *end, std::string &out) {
        using T = std::tuple_element_t<I, SupportedTypes>;
        if constexpr (std::is_same_v<T, const char *>) {
            if (static_cast<size_t>(end - p) < sizeof(uint16_t)) return end;
            uint16_t slen = 0;
            std::memcpy(&slen, p, sizeof(uint16_t));
            p += sizeof(uint16_t);
            const size_t avail = static_cast<size_t>(end - p);
            const size_t n = std::min<size_t>(slen, avail);
            out.append(p, n);
            out.push_back(' ');
            return p + n;
        } else {
            if (static_cast<size_t>(end - p) < sizeof(T)) return end;
            T val;
            std::memcpy(&val, p, sizeof(T));
            if constexpr (std::is_same_v<T, bool>) {
                out.append(val ? "true " : "false ");
            } else if constexpr (std::is_same_v<T, char>) {
                out.push_back(val);
                out.push_back(' ');
            } else if constexpr (std::is_same_v<T, const void *>) {
                if (!val) {
                    out.append("0x0 ", 4);
                } else {
                    out.append("0x", 2);
                    char tmp[32];
                    auto [ptr, ec] = std::to_chars(tmp, tmp + sizeof(tmp), reinterpret_cast<uintptr_t>(val), 16);
                    if (ec == std::errc{}) out.append(tmp, static_cast<size_t>(ptr - tmp));
                    out.push_back(' ');
                }
            } else {
                append_arithmetic(out, val);
                out.push_back(' ');
            }
            return p + sizeof(T);
        }
    }

    static const char *dispatch_decode(uint8_t id, const char *b, const char *end, std::string &out) {
        using DecodeFunc = const char *(*)(const char *, const char *, std::string &);
        static constexpr auto table = []<size_t... I>(std::index_sequence<I...>) {
            return std::array<DecodeFunc, sizeof...(I)>{&decode_element<I>...};
        }(std::make_index_sequence<std::tuple_size_v<SupportedTypes>>{});
        return (id < table.size()) ? table[id](b, end, out) : end;
    }
};

// --- 文件/控制台写入器 ---
class FileWriter {
   public:
    static constexpr size_t kBatchBufSize = 64 * 1024;

    FileWriter(std::string log_dir, std::string log_name, uint32_t roll_mb, uint32_t max_files_per_day)
        : m_roll_size(static_cast<size_t>(roll_mb == 0 ? 1 : roll_mb) * 1024 * 1024),
          m_max_files_per_day(max_files_per_day == 0 ? 1 : max_files_per_day),
          m_base_path(std::filesystem::path(std::move(log_dir)) / std::move(log_name)),
          m_is_console(false) {
        if (!m_base_path.parent_path().empty()) {
            std::error_code ec;
            std::filesystem::create_directories(m_base_path.parent_path(), ec);
        }
        m_buf.reserve(kBatchBufSize + 1024);
        const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count();
        m_current_date.assign(m_ts_cache.date_for(now_ns));
        open_or_resume_file();
    }

    FileWriter() : m_is_console(true), m_fp(stdout) {
        m_buf.reserve(kBatchBufSize + 1024);
    }

    ~FileWriter() {
        flush();
        close_file();
    }

    FileWriter(const FileWriter &) = delete;
    FileWriter &operator=(const FileWriter &) = delete;

    void write(std::string_view tid_str, const char *data, size_t size) {
        if (!m_fp) return;
        if (!m_is_console && data && size >= sizeof(LogHeader)) {
            LogHeader hdr{};
            std::memcpy(&hdr, data, sizeof(hdr));
            ensure_date_file(hdr.ts_ns);
            if (!m_fp) return;
        }
        NanoLogLine::format_to(m_buf, m_ts_cache, tid_str, data, size);
        commit_buf_line();
    }

    void write_drop_warning(uint64_t delta, uint64_t total) {
        if (!m_fp) return;
        const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count();
        ensure_date_file(now_ns);
        if (!m_fp) return;
        m_ts_cache.append(m_buf, now_ns);
        m_buf.append("[WARN][nanolog] dropped ");
        append_arithmetic(m_buf, delta);
        m_buf.append(" log messages (total: ");
        append_arithmetic(m_buf, total);
        m_buf.append(")\n");
        commit_buf_line();
    }

    void flush() {
        drain_buf();
        if (m_fp) {
            std::fflush(m_fp);
        }
    }

   private:
    void ensure_date_file(int64_t ts_ns) {
        if (m_is_console) return;
        const std::string_view date = m_ts_cache.date_for(ts_ns);
        if (date > m_current_date) [[unlikely]] {
            drain_buf();
            close_file();
            m_current_date.assign(date);
            open_or_resume_file();
        }
    }

    void commit_buf_line() {
        if (m_is_console) {
            if (m_buf.size() >= kBatchBufSize) drain_buf();
            return;
        }
        if (m_written + m_buf.size() >= m_roll_size) {
            drain_buf();
            roll_file();
        } else if (m_buf.size() >= kBatchBufSize) {
            drain_buf();
        }
    }

    std::filesystem::path file_path_for(uint32_t num) const {
        std::filesystem::path path = m_base_path;
        path += "." + m_current_date + "." + std::to_string(num) + ".txt";
        return path;
    }

    static std::FILE *open_file(const std::filesystem::path &p, bool append) {
#ifdef _MSC_VER
        return _wfsopen(p.c_str(), append ? L"ab" : L"wb", _SH_DENYNO);
#elif defined(_WIN32)
        return _wfopen(p.c_str(), append ? L"ab" : L"wb");
#else
        return std::fopen(p.c_str(), append ? "ab" : "wb");
#endif
    }

    void close_file() {
        if (!m_is_console && m_fp) {
            std::fclose(m_fp);
            m_fp = nullptr;
        }
    }

    void drain_buf() {
        if (m_buf.empty()) return;
        if (m_fp) {
            const size_t n = std::fwrite(m_buf.data(), 1, m_buf.size(), m_fp);
            if (!m_is_console) m_written += n;
        }
        m_buf.clear();
    }

    void roll_file() {
        drain_buf();
        close_file();
        m_file_num = (m_file_num % m_max_files_per_day) + 1;
        m_fp = open_file(file_path_for(m_file_num), false);
        m_written = 0;
    }

    void open_or_resume_file() {
        bool found = false;
        uint32_t best_num = 0;
        size_t best_size = 0;
        std::filesystem::file_time_type best_mtime{};

        for (uint32_t i = 1; i <= m_max_files_per_day; ++i) {
            const auto p = file_path_for(i);
            std::error_code ec;
            if (!std::filesystem::is_regular_file(p, ec)) continue;
            const auto fsz = std::filesystem::file_size(p, ec);
            if (ec) continue;
            const auto mtime = std::filesystem::last_write_time(p, ec);
            if (ec) continue;

            const size_t sz = static_cast<size_t>(fsz);
            const bool cur_unfull = sz < m_roll_size;
            const bool best_unfull = best_size < m_roll_size;
            const bool better = !found ||
                                (mtime > best_mtime) ||
                                (mtime == best_mtime && cur_unfull != best_unfull && cur_unfull) ||
                                (mtime == best_mtime && cur_unfull == best_unfull && i > best_num);
            if (better) {
                found = true;
                best_num = i;
                best_size = sz;
                best_mtime = mtime;
            }
        }

        if (!found) {
            m_file_num = 0;
            roll_file();
            return;
        }
        m_file_num = best_num;
        if (best_size < m_roll_size) {
            m_fp = open_file(file_path_for(best_num), true);
            m_written = best_size;
        } else {
            roll_file();
        }
    }

    size_t m_roll_size = 0;
    uint32_t m_max_files_per_day = 0, m_file_num = 0;
    size_t m_written = 0;
    std::filesystem::path m_base_path;
    std::string m_current_date;
    bool m_is_console;
    std::FILE *m_fp = nullptr;
    std::string m_buf;
    TimestampCache m_ts_cache;
};

class NanoLogger {
   public:
    NanoLogger(std::string dir, std::string name, uint32_t roll_mb, uint32_t max_files_per_day,
               std::atomic<uint64_t> *dropped_counter = nullptr)
        : m_state(State::READY),
          m_writer(std::move(dir), std::move(name), roll_mb, max_files_per_day),
          m_dropped_counter(dropped_counter),
          m_thread(&NanoLogger::worker, this) {}

    explicit NanoLogger(std::atomic<uint64_t> *dropped_counter = nullptr)
        : m_state(State::READY),
          m_dropped_counter(dropped_counter),
          m_thread(&NanoLogger::worker, this) {}

    ~NanoLogger() { stop(); }

    NanoLogger(const NanoLogger &) = delete;
    NanoLogger &operator=(const NanoLogger &) = delete;

    void stop() {
        std::call_once(m_stop_once, [this] {
            m_state.store(State::SHUTDOWN, std::memory_order_release);
            m_has_work.exchange(true, std::memory_order_release);
            m_has_work.notify_one();
            if (m_thread.joinable()) m_thread.join();
            m_flush_done.store(std::numeric_limits<uint64_t>::max(), std::memory_order_release);
            m_flush_done.notify_all();
        });
    }

    void register_buf(std::shared_ptr<ThreadQueue> q) {
        {
            std::lock_guard<std::mutex> lock(m_pending_mutex);
            m_pending_queues.push_back(std::move(q));
            m_has_pending.store(true, std::memory_order_release);
        }
        notify_work();
    }

    void notify_work() {
        if (!m_has_work.exchange(true, std::memory_order_release)) {
            m_has_work.notify_one();
        }
    }

    void flush() {
        const uint64_t target = m_flush_req.fetch_add(1, std::memory_order_acq_rel) + 1;
        notify_work();
        for (;;) {
            const uint64_t done = m_flush_done.load(std::memory_order_acquire);
            if (done >= target) break;
            m_flush_done.wait(done, std::memory_order_acquire);
        }
    }

   private:
    enum class State { READY, SHUTDOWN };

    void sync_pending_queues() {
        if (!m_has_pending.load(std::memory_order_acquire)) return;
        std::lock_guard<std::mutex> lock(m_pending_mutex);
        for (auto &q : m_pending_queues) {
            m_local_queues.push_back(std::move(q));
        }
        m_pending_queues.clear();
        m_has_pending.store(false, std::memory_order_release);
    }

    void worker() {
        while (m_state.load(std::memory_order_acquire) == State::READY) {
            if (!m_has_work.exchange(false, std::memory_order_acq_rel)) {
                if (m_state.load(std::memory_order_acquire) != State::READY) break;
                m_has_work.wait(false, std::memory_order_acquire);
                continue;
            }
            const uint64_t req = m_flush_req.load(std::memory_order_acquire);
            poll(false);
            if (req > m_flush_done.load(std::memory_order_relaxed)) {
                m_flush_done.store(req, std::memory_order_release);
                m_flush_done.notify_all();
            }
        }
        poll(true);
        const uint64_t req = m_flush_req.load(std::memory_order_acquire);
        if (req > m_flush_done.load(std::memory_order_relaxed)) {
            m_flush_done.store(req, std::memory_order_release);
            m_flush_done.notify_all();
        }
    }

    static int64_t peek_ts_ns(const SPSCVarQueueHeap::MsgHeader *header) {
        LogHeader hdr{};
        std::memcpy(&hdr, reinterpret_cast<const char *>(header) + sizeof(SPSCVarQueueHeap::MsgHeader), sizeof(hdr));
        return hdr.ts_ns;
    }

    void consume_msg(const ThreadQueue &tq, const SPSCVarQueueHeap::MsgHeader *hdr) {
        const char *data = reinterpret_cast<const char *>(hdr) + sizeof(SPSCVarQueueHeap::MsgHeader);
        m_writer.write(tq.tid_str, data, hdr->size - sizeof(SPSCVarQueueHeap::MsgHeader));
    }

    void reclaim_dead_queues() {
        for (size_t i = 0; i < m_local_queues.size();) {
            auto &tq = m_local_queues[i];
            const bool dead = tq->detached.load(std::memory_order_acquire);
            if (dead && tq->ring.front() == nullptr) {
                m_local_queues[i] = std::move(m_local_queues.back());
                m_local_queues.pop_back();
            } else {
                ++i;
            }
        }
    }

    void poll(bool drain) {
        static constexpr size_t kMaxBatchPerCycle = 1024;
        bool did_work = false;
        bool more = false;
        do {
            sync_pending_queues();
            for (auto &tq : m_local_queues) {
                tq->sync_name();
            }
            did_work = false;
            more = false;

            if (m_local_queues.size() == 1) {
                auto &tq = m_local_queues[0];
                size_t count = 0;
                while (auto *header = tq->ring.front()) {
                    did_work = true;
                    consume_msg(*tq, header);
                    tq->ring.pop_relaxed();
                    if (!drain && ++count >= kMaxBatchPerCycle) {
                        more = true;
                        break;
                    }
                }
                if (count > 0) tq->ring.commit_read();
                reclaim_dead_queues();
            } else if (!m_local_queues.empty()) {
                m_touched.assign(m_local_queues.size(), 0);
                size_t processed = 0;
                while (drain || processed < kMaxBatchPerCycle) {
                    size_t best_idx = 0;
                    int64_t best_ts = std::numeric_limits<int64_t>::max();
                    SPSCVarQueueHeap::MsgHeader *best_hdr = nullptr;

                    for (size_t i = 0; i < m_local_queues.size(); ++i) {
                        if (auto *h = m_local_queues[i]->ring.front()) {
                            const int64_t ts = peek_ts_ns(h);
                            if (!best_hdr || ts < best_ts) {
                                best_ts = ts;
                                best_idx = i;
                                best_hdr = h;
                            }
                        }
                    }
                    if (!best_hdr) break;

                    auto &tq = m_local_queues[best_idx];
                    consume_msg(*tq, best_hdr);
                    tq->ring.pop_relaxed();
                    m_touched[best_idx] = 1;
                    did_work = true;
                    ++processed;
                }
                if (!drain && processed >= kMaxBatchPerCycle) more = true;

                for (size_t i = 0; i < m_local_queues.size(); ++i) {
                    if (m_touched[i]) m_local_queues[i]->ring.commit_read();
                }
                reclaim_dead_queues();
            }

            const uint64_t total_dropped = m_dropped_counter ? m_dropped_counter->load(std::memory_order_relaxed) : 0;
            if (total_dropped > m_last_reported_dropped) {
                const uint64_t delta = total_dropped - m_last_reported_dropped;
                m_last_reported_dropped = total_dropped;
                m_writer.write_drop_warning(delta, total_dropped);
                did_work = true;
            }

            if (did_work) m_writer.flush();
        } while ((more && m_state.load(std::memory_order_acquire) == State::READY) || (drain && did_work));
    }

    std::atomic<State> m_state;
    FileWriter m_writer;
    std::mutex m_pending_mutex;
    std::vector<std::shared_ptr<ThreadQueue>> m_pending_queues;
    std::vector<std::shared_ptr<ThreadQueue>> m_local_queues;
    std::vector<uint8_t> m_touched;
    std::atomic<bool> m_has_pending{false};
    std::atomic<uint64_t> *m_dropped_counter = nullptr;
    uint64_t m_last_reported_dropped = 0;
    std::once_flag m_stop_once;
    alignas(kCacheLineSize) std::atomic<bool> m_has_work{false};
    alignas(kCacheLineSize) std::atomic<uint64_t> m_flush_req{0};
    alignas(kCacheLineSize) std::atomic<uint64_t> m_flush_done{0};
    std::thread m_thread;
};

struct GlobalState {
    std::mutex init_mutex;
    std::shared_ptr<NanoLogger> logger;
    std::atomic<uint64_t> generation{0};
    std::atomic<uint8_t> configured_level{static_cast<uint8_t>(LogLevel::INFO)};
    std::atomic<uint8_t> effective_level{0xFF};
    std::atomic<uint8_t> overflow_policy{static_cast<uint8_t>(OverflowPolicy::DROP)};
    std::atomic<uint64_t> dropped_count{0};
    std::atomic<uint32_t> thread_queue_size{16 * 1024 * 1024};
};

inline GlobalState g_state;

class ThreadBuffer {
   public:
    ThreadBuffer() = default;

    ~ThreadBuffer() {
        if (m_tq) {
            m_tq->detached.store(true, std::memory_order_release);
        }
        if (m_logger) {
            m_logger->notify_work();
            m_logger.reset();
        }
    }

    ThreadBuffer(const ThreadBuffer &) = delete;
    ThreadBuffer &operator=(const ThreadBuffer &) = delete;

    char *reserve(uint32_t max_bytes) {
        const uint64_t gen = g_state.generation.load(std::memory_order_acquire);
        if (m_gen != gen) [[unlikely]] {
            sync_logger();
        }
        if (!m_logger || !m_tq) return nullptr;

        char *slot = m_tq->ring.reserve(max_bytes);
        if (slot) [[likely]] {
            return slot;
        }

        if (max_bytes > m_tq->ring.max_payload_size() ||
            static_cast<OverflowPolicy>(g_state.overflow_policy.load(std::memory_order_acquire)) != OverflowPolicy::BLOCK) {
            g_state.dropped_count.fetch_add(1, std::memory_order_relaxed);
            m_logger->notify_work();
            return nullptr;
        }

        for (;;) {
            if (g_state.generation.load(std::memory_order_acquire) != m_gen) {
                sync_logger();
                if (!m_logger || !m_tq) return nullptr;
            }
            m_logger->notify_work();
            std::this_thread::yield();
            slot = m_tq->ring.reserve(max_bytes);
            if (slot) return slot;
            if (static_cast<OverflowPolicy>(g_state.overflow_policy.load(std::memory_order_acquire)) != OverflowPolicy::BLOCK) {
                g_state.dropped_count.fetch_add(1, std::memory_order_relaxed);
                m_logger->notify_work();
                return nullptr;
            }
        }
    }

    void commit(uint32_t actual_bytes) {
        m_tq->ring.commit(actual_bytes);
        m_logger->notify_work();
    }

    void push(const char *data, size_t len) {
        if (char *slot = reserve(static_cast<uint32_t>(len))) {
            std::memcpy(slot, data, len);
            commit(static_cast<uint32_t>(len));
        }
    }

    void set_name(std::string_view name) {
        m_custom_name.assign(name);
        if (m_tq && m_gen == g_state.generation.load(std::memory_order_acquire)) {
            m_tq->set_name(name);
            if (m_logger) m_logger->notify_work();
        }
    }

   private:
    void sync_logger() {
        std::lock_guard<std::mutex> lock(g_state.init_mutex);
        m_gen = g_state.generation.load(std::memory_order_relaxed);
        auto active = g_state.logger;
        if (m_logger != active) {
            if (m_tq) m_tq->detached.store(true, std::memory_order_release);
            if (m_logger) m_logger->notify_work();
            m_logger = std::move(active);
            if (m_logger) {
                const uint32_t size = g_state.thread_queue_size.load(std::memory_order_relaxed);
                m_tq = std::make_shared<ThreadQueue>(size, m_custom_name);
                m_logger->register_buf(m_tq);
            } else {
                m_tq.reset();
            }
        }
    }

    std::shared_ptr<ThreadQueue> m_tq;
    std::shared_ptr<NanoLogger> m_logger;
    std::string m_custom_name;
    uint64_t m_gen = 0;
};

inline ThreadBuffer &get_tls_buffer() {
    static thread_local ThreadBuffer tb;
    return tb;
}

#if NANOLOG_HAS_STD_FORMAT
template <typename... Args>
inline void log_fmt(const LogSite *site, const Args &...args) {
    ThreadBuffer &tb = get_tls_buffer();
    if constexpr (sizeof...(Args) == 0) {
        char *dst = tb.reserve(static_cast<uint32_t>(sizeof(LogHeader)));
        if (!dst) return;
        write_log_header(dst, site);
        tb.commit(static_cast<uint32_t>(sizeof(LogHeader)));
    } else {
        auto norm_args = std::tuple<decoded_arg_t<Args>...>{normalize_fmt_arg(args)...};
        size_t payload_size = sizeof(LogHeader);
        std::apply([&](const auto &...v) { ((payload_size += fmt_encoded_size(v)), ...); }, norm_args);
        const uint32_t reserve_bytes = static_cast<uint32_t>(std::min(payload_size, MAX_DYNAMIC_LOG_LINE_SIZE));

        char *dst = tb.reserve(reserve_bytes);
        if (!dst) return;

        write_log_header(dst, site);
        char *cursor = dst + sizeof(LogHeader);
        const char *end = dst + reserve_bytes;
        std::apply([&](const auto &...v) { (write_fmt_norm(cursor, end, v), ...); }, norm_args);
        tb.commit(static_cast<uint32_t>(cursor - dst));
    }
}
#endif

template <typename Maker>
inline void reinit_logger(uint32_t queue_mb, Maker &&make_logger) {
    std::lock_guard<std::mutex> lock(g_state.init_mutex);
    g_state.effective_level.store(0xFF, std::memory_order_release);
    if (g_state.logger) {
        g_state.logger->stop();
        g_state.logger.reset();
    }
    constexpr uint64_t kMaxQueueBytes = 1024ULL * 1024ULL * 1024ULL;
    const uint64_t bytes = std::min<uint64_t>(static_cast<uint64_t>(queue_mb) * 1024ULL * 1024ULL, kMaxQueueBytes);
    g_state.thread_queue_size.store(static_cast<uint32_t>(bytes), std::memory_order_relaxed);
    g_state.dropped_count.store(0, std::memory_order_relaxed);
    g_state.logger = make_logger();
    g_state.generation.fetch_add(1, std::memory_order_release);
    if (g_state.logger) {
        g_state.effective_level.store(g_state.configured_level.load(std::memory_order_relaxed), std::memory_order_release);
    }
}

struct NullLogLine {
    template <typename T>
    NullLogLine &operator<<(const T &) noexcept {
        return *this;
    }
};

struct LogVoidify {
    void operator&(const NanoLogLine &line) const {
        get_tls_buffer().push(line.buffer(), line.bytes_used());
    }
    void operator&(const NullLogLine &) const noexcept {}
};

}  // namespace detail

inline void initialize(std::string dir, std::string name, uint32_t roll_mb, uint32_t max_files_per_day,
                       uint32_t queue_mb = 16) {
    detail::reinit_logger(queue_mb, [&] {
        return std::make_shared<detail::NanoLogger>(
            std::move(dir), std::move(name), roll_mb, max_files_per_day, &detail::g_state.dropped_count);
    });
}

inline void initialize(uint32_t queue_mb = 16) {
    detail::reinit_logger(queue_mb, [] {
        return std::make_shared<detail::NanoLogger>(&detail::g_state.dropped_count);
    });
}

inline void flush() {
    std::shared_ptr<detail::NanoLogger> logger;
    {
        std::lock_guard<std::mutex> lock(detail::g_state.init_mutex);
        logger = detail::g_state.logger;
    }
    if (logger) logger->flush();
}

inline void shutdown() {
    std::lock_guard<std::mutex> lock(detail::g_state.init_mutex);
    detail::g_state.effective_level.store(0xFF, std::memory_order_release);
    if (detail::g_state.logger) {
        detail::g_state.logger->stop();
        detail::g_state.logger.reset();
        detail::g_state.generation.fetch_add(1, std::memory_order_release);
    }
}

inline uint64_t dropped_count() {
    return detail::g_state.dropped_count.load(std::memory_order_relaxed);
}

inline void set_overflow_policy(OverflowPolicy policy) {
    detail::g_state.overflow_policy.store(static_cast<uint8_t>(policy), std::memory_order_release);
}

inline OverflowPolicy overflow_policy() {
    return static_cast<OverflowPolicy>(detail::g_state.overflow_policy.load(std::memory_order_acquire));
}

inline void set_thread_name(std::string_view name) {
    detail::get_tls_buffer().set_name(name);
}

inline void set_log_level(LogLevel level) {
    const auto lvl = static_cast<uint8_t>(level);
    detail::g_state.configured_level.store(lvl, std::memory_order_release);
    std::lock_guard<std::mutex> lock(detail::g_state.init_mutex);
    if (detail::g_state.logger) {
        detail::g_state.effective_level.store(lvl, std::memory_order_release);
    }
}

inline bool is_logged(LogLevel level) {
    return static_cast<uint8_t>(level) >= detail::g_state.effective_level.load(std::memory_order_relaxed);
}

namespace detail {
struct LifetimeGuard {
    ~LifetimeGuard() { nanolog::shutdown(); }
};
inline LifetimeGuard g_lifetime_guard;
}  // namespace detail

}  // namespace nanolog

#define NANO_LOG(LEVEL)                                                                                       \
    !nanolog::is_logged(LEVEL) ? (void)0                                                                      \
                               : nanolog::detail::LogVoidify() &                                              \
                                     nanolog::detail::NanoLogLine([](const char *nanolog_fn) {                \
                                         static constexpr const char *nanolog_f =                             \
                                             nanolog::detail::extract_file_name(__FILE__);                      \
                                         static const nanolog::detail::LogSite site{                          \
                                             nanolog_f, nanolog_fn, static_cast<uint32_t>(__LINE__),          \
                                             (LEVEL), nullptr, &nanolog::detail::NanoLogLine::decode_stream_args}; \
                                         return &site;                                                        \
                                     }(__func__))

#if NANOLOG_HAS_STD_FORMAT
#define NANO_LOG_FMT(LEVEL, FMT, ...)                                                                        \
    do {                                                                                                     \
        if (nanolog::is_logged(LEVEL)) {                                                                     \
            [](const char *nanolog_fn, auto &&...nanolog_args) {                                             \
                static constexpr const char *nanolog_f =                                                     \
                    nanolog::detail::extract_file_name(__FILE__);                                            \
                static constexpr const char *nanolog_fmt_str = (FMT);                                        \
                nanolog::detail::validate_fmt<decltype(nanolog_args)...>(FMT);                               \
                static const nanolog::detail::LogSite nanolog_site{                                          \
                    nanolog_f,                                                                               \
                    nanolog_fn,                                                                              \
                    static_cast<uint32_t>(__LINE__),                                                         \
                    (LEVEL),                                                                                 \
                    nanolog_fmt_str,                                                                         \
                    &nanolog::detail::decode_fmt_args<                                                       \
                        nanolog::detail::decoded_arg_t<decltype(nanolog_args)>...>};                         \
                nanolog::detail::log_fmt(&nanolog_site, nanolog_args...);                                    \
            }(__func__ __VA_OPT__(, ) __VA_ARGS__);                                                          \
        }                                                                                                    \
    } while (0)
#endif

#ifdef _MSC_VER
#define NANO_LOG_DISABLED                                                                                     \
    __pragma(warning(suppress : 4127)) true                                                                   \
        ? (void)0                                                                                             \
        : nanolog::detail::LogVoidify() & nanolog::detail::NullLogLine()
#else
#define NANO_LOG_DISABLED true ? (void)0 : nanolog::detail::LogVoidify() & nanolog::detail::NullLogLine()
#endif

#if NANOLOG_ACTIVE_LEVEL <= NANOLOG_LEVEL_DEBUG
#define LOG_DEBUG NANO_LOG(nanolog::LogLevel::DEBUG)
#if NANOLOG_HAS_STD_FORMAT
#define LOG_DEBUG_FMT(FMT, ...) NANO_LOG_FMT(nanolog::LogLevel::DEBUG, FMT __VA_OPT__(, ) __VA_ARGS__)
#endif
#else
#define LOG_DEBUG NANO_LOG_DISABLED
#if NANOLOG_HAS_STD_FORMAT
#define LOG_DEBUG_FMT(FMT, ...) ((void)0)
#endif
#endif

#if NANOLOG_ACTIVE_LEVEL <= NANOLOG_LEVEL_INFO
#define LOG_INFO NANO_LOG(nanolog::LogLevel::INFO)
#if NANOLOG_HAS_STD_FORMAT
#define LOG_INFO_FMT(FMT, ...) NANO_LOG_FMT(nanolog::LogLevel::INFO, FMT __VA_OPT__(, ) __VA_ARGS__)
#endif
#else
#define LOG_INFO NANO_LOG_DISABLED
#if NANOLOG_HAS_STD_FORMAT
#define LOG_INFO_FMT(FMT, ...) ((void)0)
#endif
#endif

#if NANOLOG_ACTIVE_LEVEL <= NANOLOG_LEVEL_WARN
#define LOG_WARN NANO_LOG(nanolog::LogLevel::WARN)
#if NANOLOG_HAS_STD_FORMAT
#define LOG_WARN_FMT(FMT, ...) NANO_LOG_FMT(nanolog::LogLevel::WARN, FMT __VA_OPT__(, ) __VA_ARGS__)
#endif
#else
#define LOG_WARN NANO_LOG_DISABLED
#if NANOLOG_HAS_STD_FORMAT
#define LOG_WARN_FMT(FMT, ...) ((void)0)
#endif
#endif

#if NANOLOG_ACTIVE_LEVEL <= NANOLOG_LEVEL_ERR
#define LOG_ERR NANO_LOG(nanolog::LogLevel::ERR)
#if NANOLOG_HAS_STD_FORMAT
#define LOG_ERR_FMT(FMT, ...) NANO_LOG_FMT(nanolog::LogLevel::ERR, FMT __VA_OPT__(, ) __VA_ARGS__)
#endif
#else
#define LOG_ERR NANO_LOG_DISABLED
#if NANOLOG_HAS_STD_FORMAT
#define LOG_ERR_FMT(FMT, ...) ((void)0)
#endif
#endif

#ifdef _MSC_VER
#pragma warning(pop)
#endif
