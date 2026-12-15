#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <format>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#if defined(__SANITIZE_THREAD__)
#define NANOLOG_HAS_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define NANOLOG_HAS_TSAN 1
#else
#define NANOLOG_HAS_TSAN 0
#endif
#else
#define NANOLOG_HAS_TSAN 0
#endif

#if defined(__linux__) && !NANOLOG_HAS_TSAN
#include <linux/membarrier.h>
#include <sys/syscall.h>
#include <unistd.h>
#elif defined(_WIN32) && !NANOLOG_HAS_TSAN
extern "C" __declspec(dllimport) void __stdcall FlushProcessWriteBuffers(void);
#endif

namespace nanolog {

enum class LogLevel : uint8_t { INFO, WARN, CRIT };

// 单条日志最大长度
constexpr size_t MAX_LOG_LINE_SIZE = 512;

namespace detail {

inline constexpr size_t kCacheLineSize = 64;

inline bool init_asymmetric_barrier() {
#if defined(__linux__) && defined(SYS_membarrier) && defined(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED) && !NANOLOG_HAS_TSAN
    static const bool supported = [] {
        return ::syscall(SYS_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0) == 0;
    }();
    return supported;
#elif defined(_WIN32) && !NANOLOG_HAS_TSAN
    return true;
#else
    return false;
#endif
}

inline void asymmetric_barrier_heavy() {
#if defined(__linux__) && defined(SYS_membarrier) && defined(MEMBARRIER_CMD_PRIVATE_EXPEDITED) && !NANOLOG_HAS_TSAN
    ::syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0);
#elif defined(_WIN32) && !NANOLOG_HAS_TSAN
    FlushProcessWriteBuffers();
#endif
}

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
    TimestampCache() : m_tz(std::chrono::current_zone()) {}

    void append(std::string &out, int64_t ts_ns) {
        int64_t sec = ts_ns / 1'000'000'000LL;
        int64_t nsec = ts_ns % 1'000'000'000LL;
        if (nsec < 0) {
            --sec;
            nsec += 1'000'000'000LL;
        }

        if (!m_has_cached || sec != m_cached_sec) [[unlikely]] {
            update_cache(sec);
        }

        // "[YYYY-MM-DD HH:MM:SS." (21 chars) + 9 digits + ']' = 31 chars
        const size_t old_size = out.size();
        out.resize(old_size + 31);
        char *dst = out.data() + old_size;
        std::memcpy(dst, m_prefix, 21);
        dst += 21;

        uint32_t ns = static_cast<uint32_t>(nsec);
        for (int i = 8; i >= 0; --i) {
            dst[i] = static_cast<char>('0' + (ns % 10));
            ns /= 10;
        }
        dst[9] = ']';
    }

   private:
    void update_cache(int64_t sec) {
        const auto tp = std::chrono::sys_seconds{std::chrono::seconds{sec}};
        const std::chrono::zoned_time zt{m_tz, tp};
        auto it = std::format_to(m_prefix, "[{:%F %T}.", zt);
        if (it - m_prefix != 21) {
            std::memcpy(m_prefix, "[0000-00-00 00:00:00.", 21);
        }
        m_cached_sec = sec;
        m_has_cached = true;
    }

    const std::chrono::time_zone *m_tz = nullptr;
    int64_t m_cached_sec = 0;
    char m_prefix[32]{};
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
inline void encode_fmt_one(char *&dst, const char *end, const T &arg) {
    using Traits = FmtArgTraits<T>;
    using Decayed = typename Traits::Decayed;
    const size_t avail = static_cast<size_t>(end - dst);
    if constexpr (Traits::is_string) {
        std::string_view sv;
        if constexpr (std::is_array_v<T>) {
            sv = std::string_view(arg);
        } else if constexpr (std::is_same_v<Decayed, const char *> || std::is_same_v<Decayed, char *>) {
            const char *p = arg;
            sv = p ? std::string_view(p) : std::string_view("(null)");
        } else {
            sv = arg;
        }
        dst += write_len_prefixed_str(dst, avail, sv);
    } else if constexpr (Traits::is_ptr) {
        const void *ptr = arg;
        if (avail >= sizeof(ptr)) {
            std::memcpy(dst, &ptr, sizeof(ptr));
            dst += sizeof(ptr);
        }
    } else {
        static_assert(std::is_trivially_copyable_v<Decayed>,
                      "LOG_*_FMT argument must be trivially copyable or string");
        if (avail >= sizeof(Decayed)) {
            std::memcpy(dst, &arg, sizeof(Decayed));
            dst += sizeof(Decayed);
        }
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

class SPSCVarQueueHeap {
   public:
    struct MsgHeader {
        uint32_t size;  // 整个消息的大小（含 header）；0=空，1=回绕哨兵
    };

    static constexpr uint32_t BLK_SIZE = sizeof(MsgHeader);

    explicit SPSCVarQueueHeap(uint32_t buffer_bytes) {
        blk_cnt = buffer_bytes / BLK_SIZE;
        if (blk_cnt < 2) {
            blk_cnt = 2;
        }

        const size_t alloc_size = static_cast<size_t>(blk_cnt) * sizeof(MsgHeader);
        blk = static_cast<MsgHeader *>(::operator new(alloc_size, std::align_val_t(kCacheLineSize)));
        blk[0].size = 0;

        p.free_write_cnt_cache = blk_cnt;
        p.write_idx_cache = 0;
        p.pending_size = 0;
        p.pending_blk_sz = 0;
        c.read_idx_cache = 0;
        c_shared.read_idx.store(0, std::memory_order_relaxed);

        std::ostringstream oss;
        oss << std::this_thread::get_id();
        m_tid_str = oss.str();
    }

    ~SPSCVarQueueHeap() {
        if (blk) {
            ::operator delete(blk, static_cast<size_t>(blk_cnt) * sizeof(MsgHeader), std::align_val_t(kCacheLineSize));
        }
    }

    SPSCVarQueueHeap(const SPSCVarQueueHeap &) = delete;
    SPSCVarQueueHeap &operator=(const SPSCVarQueueHeap &) = delete;
    SPSCVarQueueHeap(SPSCVarQueueHeap &&) = delete;
    SPSCVarQueueHeap &operator=(SPSCVarQueueHeap &&) = delete;

    [[nodiscard]] MsgHeader *alloc(uint32_t data_size) {
        if (data_size > std::numeric_limits<uint32_t>::max() - sizeof(MsgHeader) - (BLK_SIZE - 1)) {
            return nullptr;
        }
        const uint32_t total_size = data_size + static_cast<uint32_t>(sizeof(MsgHeader));
        const uint32_t blk_needed = (total_size + BLK_SIZE - 1) / BLK_SIZE;

        if (blk_needed >= p.free_write_cnt_cache) {
            uint32_t r_idx = c_shared.read_idx.load(std::memory_order_acquire);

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

        uint32_t next_idx = p.write_idx_cache + p.pending_blk_sz;
        if (next_idx < blk_cnt) {
            std::atomic_ref<uint32_t>(blk[next_idx].size).store(0, std::memory_order_relaxed);
        }

        std::atomic_ref<uint32_t>(current_msg.size).store(p.pending_size, std::memory_order_release);

        p.write_idx_cache = (next_idx == blk_cnt) ? 0 : next_idx;
        p.free_write_cnt_cache -= p.pending_blk_sz;
    }

    [[nodiscard]] char *reserve(uint32_t max_data_size) {
        MsgHeader *h = alloc(max_data_size);
        if (!h) return nullptr;
        return reinterpret_cast<char *>(h) + sizeof(MsgHeader);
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

        if (s == 0) return nullptr;
        return &blk[c.read_idx_cache];
    }

    void pop_relaxed() {
        uint32_t s = std::atomic_ref<uint32_t>(blk[c.read_idx_cache].size).load(std::memory_order_relaxed);
        uint32_t blk_sz = (s + BLK_SIZE - 1) / BLK_SIZE;

        c.read_idx_cache += blk_sz;
        if (c.read_idx_cache >= blk_cnt) c.read_idx_cache = 0;
    }

    void commit_read() {
        c_shared.read_idx.store(c.read_idx_cache, std::memory_order_release);
    }

    void mark_detached() { m_detached.store(true, std::memory_order_release); }
    bool is_detached() const { return m_detached.load(std::memory_order_acquire); }
    const std::string &tid_str() const { return m_tid_str; }

   private:
    MsgHeader *blk = nullptr;
    uint32_t blk_cnt = 0;
    std::string m_tid_str;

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

    alignas(kCacheLineSize) std::atomic<bool> m_detached{false};
};

}  // namespace detail

class ThreadBuffer;
inline ThreadBuffer &get_tls_buffer();

// --- 日志行构建器 (零拷贝直写 SPSC 或重入回退栈缓存) ---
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

    explicit NanoLogLine(const detail::LogSite *site);
    ~NanoLogLine();

    NanoLogLine(const NanoLogLine &) = delete;
    NanoLogLine &operator=(const NanoLogLine &) = delete;
    NanoLogLine(NanoLogLine &&) = delete;
    NanoLogLine &operator=(NanoLogLine &&) = delete;

    void commit();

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

    static void decode_stream_args(std::string &out, const char *b, const char *end, const char * /*fmt*/) {
        while (b < end) {
            const uint8_t id = static_cast<uint8_t>(*b++);
            b = dispatch_decode(id, b, end, out);
        }
    }

    static void format_to(std::string &out,
                          detail::TimestampCache &ts_cache,
                          std::string_view tid_str,
                          const char *start,
                          size_t len) {
        if (!start || len < sizeof(detail::LogHeader)) return;
        detail::LogHeader hdr{};
        std::memcpy(&hdr, start, sizeof(hdr));
        const char *b = start + sizeof(hdr);
        const char *end = start + len;

        ts_cache.append(out, hdr.ts_ns);

        static constexpr const char *level_strs[] = {"INFO", "WARN", "CRIT"};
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
        detail::append_arithmetic(out, line);
        out.append("] ", 2);

        if (hdr.site && hdr.site->decode) {
            hdr.site->decode(out, b, end, hdr.site->fmt);
        }
        out.push_back('\n');
    }

   private:
    enum class Target : uint8_t { DROPPED, QUEUE, STACK };

    ThreadBuffer *m_tb = nullptr;
    char *m_buf = nullptr;
    size_t m_bytes_used = 0;
    Target m_target = Target::DROPPED;
    char m_fallback[MAX_LOG_LINE_SIZE];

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
        if (!m_buf || !has_space(sizeof(T) + 1)) return;
        *reinterpret_cast<uint8_t *>(curr()) = get_type_id<T>();
        m_bytes_used++;
        std::memcpy(curr(), &arg, sizeof(T));
        m_bytes_used += sizeof(T);
    }

    void encode_string(std::string_view sv) {
        constexpr size_t kStrMetaSize = 1 + sizeof(uint16_t);
        if (!m_buf || !has_space(kStrMetaSize)) return;
        *reinterpret_cast<uint8_t *>(curr()) = get_type_id<const char *>();
        m_bytes_used++;
        m_bytes_used += detail::write_len_prefixed_str(curr(), MAX_LOG_LINE_SIZE - m_bytes_used, sv);
    }

    bool has_space(size_t size) const { return m_bytes_used + size <= MAX_LOG_LINE_SIZE; }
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
                    if (ec == std::errc{}) {
                        out.append(tmp, static_cast<size_t>(ptr - tmp));
                    }
                    out.push_back(' ');
                }
            } else {
                detail::append_arithmetic(out, val);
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
        if (id >= table.size()) return end;
        return table[id](b, end, out);
    }
};

// --- 文件/控制台写入器 ---
class FileWriter {
   public:
    static constexpr size_t kBatchBufSize = 64 * 1024;

    FileWriter(std::string log_dir, std::string log_name, uint32_t roll_mb, uint32_t max_files)
        : m_roll_size(static_cast<size_t>(roll_mb) * 1024 * 1024),
          m_max_files(max_files == 0 ? 1 : max_files),
          m_base_path(std::filesystem::path(std::move(log_dir)) / std::move(log_name)),
          m_is_console(false) {
        if (!m_base_path.parent_path().empty()) {
            std::filesystem::create_directories(m_base_path.parent_path());
        }
        m_buf.reserve(kBatchBufSize + 1024);
        roll_file();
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
        NanoLogLine::format_to(m_buf, m_ts_cache, tid_str, data, size);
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

    void flush() {
        drain_buf();
        if (m_fp) {
            std::fflush(m_fp);
        }
    }

   private:
    static std::FILE *open_file(const std::filesystem::path &p) {
#ifdef _WIN32
        return _wfopen(p.c_str(), L"wb");
#else
        return std::fopen(p.c_str(), "wb");
#endif
    }

    void close_file() {
        if (!m_is_console && m_fp) {
            std::fclose(m_fp);
            m_fp = nullptr;
        }
    }

    void drain_buf() {
        if (m_buf.empty() || !m_fp) return;
        const size_t n = std::fwrite(m_buf.data(), 1, m_buf.size(), m_fp);
        if (!m_is_console) {
            m_written += n;
        }
        m_buf.clear();
    }

    void roll_file() {
        drain_buf();
        close_file();
        m_file_num = (m_file_num % m_max_files) + 1;
        std::filesystem::path path = m_base_path;
        path += "." + std::to_string(m_file_num) + ".txt";
        m_fp = open_file(path);
        m_written = 0;
    }

    size_t m_roll_size = 0;
    uint32_t m_max_files = 0, m_file_num = 0;
    size_t m_written = 0;
    std::filesystem::path m_base_path;
    bool m_is_console;
    std::FILE *m_fp = nullptr;
    std::string m_buf;
    detail::TimestampCache m_ts_cache;
};

using TLSSPSCQueue = detail::SPSCVarQueueHeap;

class NanoLogger {
   public:
    NanoLogger(std::string dir, std::string name, uint32_t roll_mb, uint32_t max_files)
        : m_use_asym_barrier(detail::init_asymmetric_barrier()),
          m_state(State::READY),
          m_writer(std::move(dir), std::move(name), roll_mb, max_files),
          m_thread(&NanoLogger::worker, this) {}

    NanoLogger()
        : m_use_asym_barrier(detail::init_asymmetric_barrier()),
          m_state(State::READY),
          m_thread(&NanoLogger::worker, this) {}

    ~NanoLogger() { stop(); }

    NanoLogger(const NanoLogger &) = delete;
    NanoLogger &operator=(const NanoLogger &) = delete;

    void stop() {
        std::call_once(m_stop_once, [this] {
            m_state.store(State::SHUTDOWN, std::memory_order_release);
            if (m_use_asym_barrier) {
                m_worker_sleeping.store(false, std::memory_order_release);
                m_worker_sleeping.notify_one();
            } else {
                m_has_work.exchange(true, std::memory_order_release);
                m_has_work.notify_one();
            }
            if (m_thread.joinable()) m_thread.join();
            m_flush_done.store(std::numeric_limits<uint64_t>::max(), std::memory_order_release);
            m_flush_done.notify_all();
        });
    }

    void register_buf(std::shared_ptr<TLSSPSCQueue> q) {
        {
            std::lock_guard<std::mutex> lock(m_pending_mutex);
            m_pending_queues.push_back(std::move(q));
            m_has_pending.store(true, std::memory_order_release);
        }
        notify_work();
    }

    void notify_work() {
        if (m_use_asym_barrier) {
            std::atomic_signal_fence(std::memory_order_seq_cst);
            if (m_worker_sleeping.load(std::memory_order_relaxed)) [[unlikely]] {
                if (m_worker_sleeping.exchange(false, std::memory_order_release)) {
                    m_worker_sleeping.notify_one();
                }
            }
        } else {
            if (!m_has_work.exchange(true, std::memory_order_release)) {
                m_has_work.notify_one();
            }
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

    bool has_any_work() {
        if (m_has_pending.load(std::memory_order_acquire)) return true;
        if (m_flush_req.load(std::memory_order_acquire) > m_flush_done.load(std::memory_order_relaxed)) return true;
        for (const auto &q : m_local_queues) {
            if (q->is_detached() || q->front() != nullptr) return true;
        }
        return false;
    }

    void process_cycle() {
        const uint64_t req = m_flush_req.load(std::memory_order_acquire);
        poll(false);
        if (req > m_flush_done.load(std::memory_order_relaxed)) {
            m_flush_done.store(req, std::memory_order_release);
            m_flush_done.notify_all();
        }
    }

    void worker() {
        while (m_state.load(std::memory_order_acquire) == State::READY) {
            if (m_use_asym_barrier) {
                process_cycle();
                if (m_state.load(std::memory_order_acquire) != State::READY) break;

                // 短暂自旋吸收微突发
                bool found = false;
                for (int spin = 0; spin < 32; ++spin) {
                    if (has_any_work()) {
                        found = true;
                        break;
                    }
                }
                if (found) continue;

                m_worker_sleeping.store(true, std::memory_order_relaxed);
                detail::asymmetric_barrier_heavy();
                if (m_state.load(std::memory_order_acquire) != State::READY || has_any_work()) {
                    m_worker_sleeping.store(false, std::memory_order_relaxed);
                    continue;
                }
                m_worker_sleeping.wait(true, std::memory_order_acquire);
                m_worker_sleeping.store(false, std::memory_order_relaxed);
            } else {
                if (!m_has_work.exchange(false, std::memory_order_acq_rel)) {
                    if (m_state.load(std::memory_order_acquire) != State::READY) break;
                    m_has_work.wait(false, std::memory_order_acquire);
                    continue;
                }
                process_cycle();
            }
        }
        poll(true);
        const uint64_t req = m_flush_req.load(std::memory_order_acquire);
        if (req > m_flush_done.load(std::memory_order_relaxed)) {
            m_flush_done.store(req, std::memory_order_release);
            m_flush_done.notify_all();
        }
    }

    static int64_t peek_ts_ns(const TLSSPSCQueue::MsgHeader *header) {
        detail::LogHeader hdr{};
        std::memcpy(&hdr, reinterpret_cast<const char *>(header) + sizeof(TLSSPSCQueue::MsgHeader), sizeof(hdr));
        return hdr.ts_ns;
    }

    void poll(bool drain) {
        static constexpr size_t kMaxBatchPerCycle = 1024;
        bool did_work = false;
        bool more = false;
        do {
            sync_pending_queues();
            did_work = false;
            more = false;

            if (m_local_queues.size() == 1) {
                auto &q = m_local_queues[0];
                const bool dead = q->is_detached();
                size_t count = 0;
                while (auto *header = q->front()) {
                    did_work = true;
                    const char *data = reinterpret_cast<const char *>(header) + sizeof(TLSSPSCQueue::MsgHeader);
                    m_writer.write(q->tid_str(), data, header->size - sizeof(TLSSPSCQueue::MsgHeader));
                    q->pop_relaxed();
                    if (!drain && ++count >= kMaxBatchPerCycle) {
                        more = true;
                        break;
                    }
                }
                if (count > 0) q->commit_read();
                if (dead && q->front() == nullptr) {
                    m_local_queues.pop_back();
                }
            } else if (!m_local_queues.empty()) {
                m_touched.assign(m_local_queues.size(), false);
                size_t processed = 0;
                while (drain || processed < kMaxBatchPerCycle) {
                    size_t best_idx = std::numeric_limits<size_t>::max();
                    int64_t best_ts = std::numeric_limits<int64_t>::max();
                    TLSSPSCQueue::MsgHeader *best_hdr = nullptr;

                    for (size_t i = 0; i < m_local_queues.size(); ++i) {
                        if (auto *h = m_local_queues[i]->front()) {
                            const int64_t ts = peek_ts_ns(h);
                            if (best_hdr == nullptr || ts < best_ts) {
                                best_ts = ts;
                                best_idx = i;
                                best_hdr = h;
                            }
                        }
                    }

                    if (!best_hdr) break;

                    auto &q = m_local_queues[best_idx];
                    const char *data = reinterpret_cast<const char *>(best_hdr) + sizeof(TLSSPSCQueue::MsgHeader);
                    m_writer.write(q->tid_str(), data, best_hdr->size - sizeof(TLSSPSCQueue::MsgHeader));
                    q->pop_relaxed();
                    m_touched[best_idx] = true;
                    did_work = true;
                    ++processed;
                }
                if (!drain && processed >= kMaxBatchPerCycle) {
                    more = true;
                }

                for (size_t i = 0; i < m_local_queues.size(); ++i) {
                    if (m_touched[i]) {
                        m_local_queues[i]->commit_read();
                    }
                }

                for (size_t i = 0; i < m_local_queues.size();) {
                    auto &q = m_local_queues[i];
                    const bool dead = q->is_detached();
                    if (dead && q->front() == nullptr) {
                        m_local_queues[i] = std::move(m_local_queues.back());
                        m_local_queues.pop_back();
                    } else {
                        ++i;
                    }
                }
            }

            if (did_work) {
                m_writer.flush();
            }
        } while ((more && m_state.load(std::memory_order_acquire) == State::READY) || (drain && did_work));
    }

    const bool m_use_asym_barrier;
    std::atomic<State> m_state;
    FileWriter m_writer;
    std::mutex m_pending_mutex;
    std::vector<std::shared_ptr<TLSSPSCQueue>> m_pending_queues;
    std::vector<std::shared_ptr<TLSSPSCQueue>> m_local_queues;
    std::vector<bool> m_touched;
    std::atomic<bool> m_has_pending{false};
    std::once_flag m_stop_once;
    alignas(detail::kCacheLineSize) std::atomic<bool> m_has_work{false};
    alignas(detail::kCacheLineSize) std::atomic<bool> m_worker_sleeping{false};
    alignas(detail::kCacheLineSize) std::atomic<uint64_t> m_flush_req{0};
    alignas(detail::kCacheLineSize) std::atomic<uint64_t> m_flush_done{0};
    std::thread m_thread;
};

// 全局生命周期与配置状态
inline std::mutex g_init_mutex;
inline std::shared_ptr<NanoLogger> g_logger;
inline std::atomic<uint64_t> g_generation{0};
inline std::atomic<uint8_t> g_configured_level{static_cast<uint8_t>(LogLevel::INFO)};
inline std::atomic<uint8_t> g_effective_level{0xFF};
inline std::atomic<uint64_t> g_dropped_count{0};
inline std::atomic<uint32_t> g_thread_queue_size{16 * 1024 * 1024};

class ThreadBuffer {
   public:
    ThreadBuffer() = default;

    ~ThreadBuffer() {
        if (m_queue) {
            m_queue->mark_detached();
        }
        if (m_logger) {
            m_logger->notify_work();
            m_logger.reset();
        }
    }

    ThreadBuffer(const ThreadBuffer &) = delete;
    ThreadBuffer &operator=(const ThreadBuffer &) = delete;

    // 申请零拷贝槽位：成功返回槽位指针（并置 m_in_use=true），队列满返回 nullptr，未初始化设 active=false
    char *begin_reserve(bool &active, bool &reentrant) {
        const uint64_t gen = g_generation.load(std::memory_order_acquire);
        if (m_gen != gen) [[unlikely]] {
            sync_logger();
        }
        if (!m_logger || !m_queue) {
            active = false;
            reentrant = false;
            return nullptr;
        }
        active = true;
        if (m_in_use) [[unlikely]] {
            reentrant = true;
            return nullptr;
        }
        reentrant = false;
        char *slot = m_queue->reserve(static_cast<uint32_t>(MAX_LOG_LINE_SIZE));
        if (!slot) {
            g_dropped_count.fetch_add(1, std::memory_order_relaxed);
            return nullptr;
        }
        m_in_use = true;
        return slot;
    }

    void commit_reserved(size_t actual_bytes) {
        m_queue->commit(static_cast<uint32_t>(actual_bytes));
        m_in_use = false;
        m_logger->notify_work();
        flush_deferred();
    }

    void abort_reserved() {
        m_in_use = false;
        flush_deferred();
    }

    void push_deferred(const char *data, size_t len) {
        m_deferred.emplace_back(data, len);
    }

   private:
    void flush_deferred() {
        if (m_deferred.empty()) [[likely]] return;
        bool any_pushed = false;
        for (const auto &msg : m_deferred) {
            if (char *slot = m_queue ? m_queue->reserve(static_cast<uint32_t>(msg.size())) : nullptr) {
                std::memcpy(slot, msg.data(), msg.size());
                m_queue->commit(static_cast<uint32_t>(msg.size()));
                any_pushed = true;
            } else {
                g_dropped_count.fetch_add(1, std::memory_order_relaxed);
            }
        }
        m_deferred.clear();
        if (any_pushed && m_logger) {
            m_logger->notify_work();
        }
    }

    void sync_logger() {
        std::lock_guard<std::mutex> lock(g_init_mutex);
        m_gen = g_generation.load(std::memory_order_relaxed);
        auto active = g_logger;
        if (m_logger != active) {
            if (m_queue) {
                m_queue->mark_detached();
            }
            if (m_logger) {
                m_logger->notify_work();
            }
            m_logger = std::move(active);
            if (m_logger) {
                const uint32_t size = g_thread_queue_size.load(std::memory_order_relaxed);
                m_queue = std::make_shared<TLSSPSCQueue>(size);
                m_logger->register_buf(m_queue);
            } else {
                m_queue.reset();
            }
        }
    }

    std::shared_ptr<TLSSPSCQueue> m_queue;
    std::shared_ptr<NanoLogger> m_logger;
    uint64_t m_gen = 0;
    bool m_in_use = false;
    std::vector<std::string> m_deferred;
};

inline ThreadBuffer &get_tls_buffer() {
    static thread_local ThreadBuffer tb;
    return tb;
}

inline NanoLogLine::NanoLogLine(const detail::LogSite *site) : m_tb(&get_tls_buffer()) {
    bool active = false;
    bool reentrant = false;
    char *slot = m_tb->begin_reserve(active, reentrant);
    if (!active) {
        m_target = Target::DROPPED;
        return;
    }
    if (slot) {
        m_buf = slot;
        m_target = Target::QUEUE;
    } else if (reentrant) {
        m_buf = m_fallback;
        m_target = Target::STACK;
    } else {
        m_target = Target::DROPPED;
        return;
    }

    detail::write_log_header(m_buf, site);
    m_bytes_used = sizeof(detail::LogHeader);
}

inline NanoLogLine::~NanoLogLine() {
    if (m_target == Target::QUEUE && m_tb) {
        m_tb->abort_reserved();
    }
}

inline void NanoLogLine::commit() {
    if (m_target == Target::QUEUE) {
        m_target = Target::DROPPED;
        m_tb->commit_reserved(m_bytes_used);
    } else if (m_target == Target::STACK) {
        m_target = Target::DROPPED;
        m_tb->push_deferred(m_buf, m_bytes_used);
    }
}

namespace detail {

template <typename... Args>
inline void log_fmt(const LogSite *site, const Args &...args) {
    ThreadBuffer &tb = get_tls_buffer();
    bool active = false;
    bool reentrant = false;
    char *slot = tb.begin_reserve(active, reentrant);
    if (!active) return;

    char fallback[MAX_LOG_LINE_SIZE];
    char *dst = nullptr;
    bool is_queue = false;
    if (slot) {
        dst = slot;
        is_queue = true;
    } else if (reentrant) {
        dst = fallback;
    } else {
        return;
    }

    struct ReserveGuard {
        ThreadBuffer *tb_ptr = nullptr;
        bool committed = false;
        ~ReserveGuard() {
            if (tb_ptr && !committed) tb_ptr->abort_reserved();
        }
    } guard{is_queue ? &tb : nullptr, false};

    write_log_header(dst, site);
    char *cursor = dst + sizeof(LogHeader);
    const char *end = dst + MAX_LOG_LINE_SIZE;
    if constexpr (sizeof...(Args) > 0) {
        (encode_fmt_one(cursor, end, args), ...);
    } else {
        (void)end;
    }
    const size_t actual_bytes = static_cast<size_t>(cursor - dst);

    if (is_queue) {
        guard.committed = true;
        tb.commit_reserved(actual_bytes);
    } else {
        tb.push_deferred(dst, actual_bytes);
    }
}

inline void reset_logger(std::shared_ptr<NanoLogger> next) {
    g_effective_level.store(0xFF, std::memory_order_release);
    if (g_logger) {
        g_logger->stop();
        g_logger.reset();
    }
    g_logger = std::move(next);
    g_generation.fetch_add(1, std::memory_order_release);
    if (g_logger) {
        g_effective_level.store(g_configured_level.load(std::memory_order_relaxed), std::memory_order_release);
    }
}

}  // namespace detail

inline void initialize(std::string dir, std::string name, uint32_t roll_mb, uint32_t max_files, uint32_t queue_mb = 16) {
    std::lock_guard<std::mutex> lock(g_init_mutex);
    detail::reset_logger(nullptr);
    g_thread_queue_size.store(queue_mb * 1024 * 1024, std::memory_order_relaxed);
    detail::reset_logger(std::make_shared<NanoLogger>(std::move(dir), std::move(name), roll_mb, max_files));
}

inline void initialize(uint32_t queue_mb = 16) {
    std::lock_guard<std::mutex> lock(g_init_mutex);
    detail::reset_logger(nullptr);
    g_thread_queue_size.store(queue_mb * 1024 * 1024, std::memory_order_relaxed);
    detail::reset_logger(std::make_shared<NanoLogger>());
}

inline void flush() {
    std::shared_ptr<NanoLogger> logger;
    {
        std::lock_guard<std::mutex> lock(g_init_mutex);
        logger = g_logger;
    }
    if (logger) {
        logger->flush();
    }
}

inline void shutdown() {
    std::lock_guard<std::mutex> lock(g_init_mutex);
    detail::reset_logger(nullptr);
}

inline uint64_t dropped_count() {
    return g_dropped_count.load(std::memory_order_relaxed);
}

inline void set_log_level(LogLevel level) {
    const auto lvl = static_cast<uint8_t>(level);
    g_configured_level.store(lvl, std::memory_order_release);
    std::lock_guard<std::mutex> lock(g_init_mutex);
    if (g_logger) {
        g_effective_level.store(lvl, std::memory_order_release);
    }
}

inline bool is_logged(LogLevel level) {
    return static_cast<uint8_t>(level) >= g_effective_level.load(std::memory_order_relaxed);
}

struct LogVoidify {
    void operator&(NanoLogLine &logline) const { logline.commit(); }
    void operator&(NanoLogLine &&logline) const { logline.commit(); }
};

namespace detail {
struct LifetimeGuard {
    ~LifetimeGuard() { nanolog::shutdown(); }
};
inline LifetimeGuard g_lifetime_guard;
}  // namespace detail

}  // namespace nanolog

#define NANO_LOG(LEVEL)                                                                               \
    !nanolog::is_logged(LEVEL) ? (void)0                                                              \
                               : nanolog::LogVoidify() &                                              \
                                     nanolog::NanoLogLine([](const char *nanolog_fn) {                \
                                         static constexpr const char *nanolog_f =                     \
                                             nanolog::detail::extract_file_name(__FILE__);              \
                                         static const nanolog::detail::LogSite site{                  \
                                             nanolog_f, nanolog_fn, static_cast<uint32_t>(__LINE__),  \
                                             (LEVEL), nullptr, &nanolog::NanoLogLine::decode_stream_args}; \
                                         return &site;                                                \
                                     }(__func__))

#define LOG_INFO NANO_LOG(nanolog::LogLevel::INFO)
#define LOG_WARN NANO_LOG(nanolog::LogLevel::WARN)
#define LOG_CRIT NANO_LOG(nanolog::LogLevel::CRIT)

#define NANO_LOG_FMT(LEVEL, FMT, ...)                                                                        \
    do {                                                                                                     \
        if (nanolog::is_logged(LEVEL)) {                                                                     \
            [&](const char *nanolog_fn, auto &&...nanolog_args) {                                            \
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

#define LOG_INFO_FMT(FMT, ...) NANO_LOG_FMT(nanolog::LogLevel::INFO, FMT __VA_OPT__(, ) __VA_ARGS__)
#define LOG_WARN_FMT(FMT, ...) NANO_LOG_FMT(nanolog::LogLevel::WARN, FMT __VA_OPT__(, ) __VA_ARGS__)
#define LOG_CRIT_FMT(FMT, ...) NANO_LOG_FMT(nanolog::LogLevel::CRIT, FMT __VA_OPT__(, ) __VA_ARGS__)
