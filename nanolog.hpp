#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace nanolog {

enum class LogLevel : uint8_t { INFO, WARN, CRIT };

// 单条日志最大长度 (栈上缓存大小)
constexpr size_t MAX_LOG_LINE_SIZE = 512;

namespace detail {

inline constexpr size_t kCacheLineSize = 64;

constexpr const char *get_file_name(const char *path) {
    if (!path) return nullptr;
    std::string_view sv(path);
    auto pos = sv.find_last_of("\\/");
    return (pos == std::string_view::npos) ? path : path + pos + 1;
}

template <typename T, typename Header>
concept MsgWriter = requires(T t, Header *h) { t(h); };

template <typename T, typename Header>
concept MsgReader = requires(T t, Header *h) { t(h); };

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

        size_t alloc_size = static_cast<size_t>(blk_cnt) * sizeof(MsgHeader);
        blk = static_cast<MsgHeader *>(::operator new(alloc_size, std::align_val_t(kCacheLineSize)));
        std::memset(blk, 0, alloc_size);

        p.free_write_cnt_cache = blk_cnt;
        p.write_idx_cache = 0;
        p.pending_size = 0;
        p.pending_blk_sz = 0;
        c.read_idx_cache = 0;

        p_shared.write_idx.store(0, std::memory_order_relaxed);
        c_shared.read_idx.store(0, std::memory_order_relaxed);
    }

    ~SPSCVarQueueHeap() {
        if (blk) {
            ::operator delete(blk, std::align_val_t(kCacheLineSize));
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
        p_shared.write_idx.store(p.write_idx_cache, std::memory_order_release);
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

    void pop() {
        uint32_t s = std::atomic_ref<uint32_t>(blk[c.read_idx_cache].size).load(std::memory_order_relaxed);
        uint32_t blk_sz = (s + BLK_SIZE - 1) / BLK_SIZE;

        c.read_idx_cache += blk_sz;
        if (c.read_idx_cache >= blk_cnt) c.read_idx_cache = 0;

        c_shared.read_idx.store(c.read_idx_cache, std::memory_order_release);
    }

    template <MsgWriter<MsgHeader> Writer>
    bool tryPush(uint32_t size, Writer writer) {
        MsgHeader *h = alloc(size);
        if (!h) return false;
        writer(h);
        push();
        return true;
    }

    template <MsgReader<MsgHeader> Reader>
    bool tryPop(Reader reader) {
        MsgHeader *h = front();
        if (!h) return false;
        reader(h);
        pop();
        return true;
    }

    void mark_detached() { m_detached.store(true, std::memory_order_release); }
    bool is_detached() const { return m_detached.load(std::memory_order_acquire); }

   private:
    MsgHeader *blk = nullptr;
    uint32_t blk_cnt = 0;

    struct alignas(kCacheLineSize) {
        std::atomic<uint32_t> write_idx{0};
    } p_shared;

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

// --- 日志行构建器 (栈上对象) ---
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

    static constexpr size_t kHeaderSize =
        sizeof(int64_t) + sizeof(std::thread::id) + sizeof(const char *) + sizeof(const char *) + sizeof(uint32_t) + sizeof(LogLevel);
    static_assert(kHeaderSize <= MAX_LOG_LINE_SIZE, "MAX_LOG_LINE_SIZE is too small for log header");

    NanoLogLine(LogLevel level, const char *file, const char *func, uint32_t line) : m_bytes_used(0) {
        const int64_t ts_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count();
        encode_raw(ts_ns,
                   std::this_thread::get_id(),
                   detail::get_file_name(file),
                   func,
                   line,
                   level);
    }

    NanoLogLine(const NanoLogLine &) = delete;
    NanoLogLine &operator=(const NanoLogLine &) = delete;
    NanoLogLine(NanoLogLine &&) = default;
    NanoLogLine &operator=(NanoLogLine &&) = default;

    NanoLogLine &operator<<(bool arg) {
        encode_with_id<bool>(arg);
        return *this;
    }

    NanoLogLine &operator<<(char arg) {
        encode_with_id<char>(arg);
        return *this;
    }

    template <typename T>
        requires(std::is_integral_v<T> && !std::is_same_v<T, bool> && !std::is_same_v<T, char>)
    NanoLogLine &operator<<(T arg) {
        if constexpr (std::is_signed_v<T>) {
            if constexpr (sizeof(T) == 1) {
                encode_with_id<int8_t>(static_cast<int8_t>(arg));
            } else if constexpr (sizeof(T) == 2) {
                encode_with_id<int16_t>(static_cast<int16_t>(arg));
            } else if constexpr (sizeof(T) == 4) {
                encode_with_id<int32_t>(static_cast<int32_t>(arg));
            } else {
                encode_with_id<int64_t>(static_cast<int64_t>(arg));
            }
        } else {
            if constexpr (sizeof(T) == 1) {
                encode_with_id<uint8_t>(static_cast<uint8_t>(arg));
            } else if constexpr (sizeof(T) == 2) {
                encode_with_id<uint16_t>(static_cast<uint16_t>(arg));
            } else if constexpr (sizeof(T) == 4) {
                encode_with_id<uint32_t>(static_cast<uint32_t>(arg));
            } else {
                encode_with_id<uint64_t>(static_cast<uint64_t>(arg));
            }
        }
        return *this;
    }

    NanoLogLine &operator<<(float arg) {
        encode_with_id<float>(arg);
        return *this;
    }

    NanoLogLine &operator<<(double arg) {
        encode_with_id<double>(arg);
        return *this;
    }

    NanoLogLine &operator<<(long double arg) {
        encode_with_id<double>(static_cast<double>(arg));
        return *this;
    }

    NanoLogLine &operator<<(const void *arg) {
        encode_with_id<const void *>(arg);
        return *this;
    }

    NanoLogLine &operator<<(std::nullptr_t) {
        encode_string("nullptr");
        return *this;
    }

    NanoLogLine &operator<<(std::string_view arg) {
        encode_string(arg);
        return *this;
    }

    NanoLogLine &operator<<(const std::string &arg) {
        encode_string(arg);
        return *this;
    }

    NanoLogLine &operator<<(const char *arg) {
        encode_string(arg ? std::string_view(arg) : std::string_view("(null)"));
        return *this;
    }

    NanoLogLine &operator<<(char *arg) {
        encode_string(arg ? std::string_view(arg) : std::string_view("(null)"));
        return *this;
    }

    const char *buffer() const { return m_stack_buffer; }
    size_t bytes_used() const { return m_bytes_used; }

    static void stringify(std::ostream &os, const char *start, size_t len) {
        if (!start || len < kHeaderSize) return;
        const char *b = start;
        const char *end = start + len;

        auto ts_ns = decode_raw<int64_t>(b);
        auto tid = decode_raw<std::thread::id>(b);
        auto file = decode_raw<const char *>(b);
        auto func = decode_raw<const char *>(b);
        auto line = decode_raw<uint32_t>(b);
        auto level = decode_raw<LogLevel>(b);

        auto tp = std::chrono::sys_time<std::chrono::nanoseconds>{std::chrono::nanoseconds{ts_ns}};
        auto formatted_local_tp = std::format("[{:%F %T}]", std::chrono::zoned_time{std::chrono::current_zone(), tp});

        static constexpr const char *level_strs[] = {"INFO", "WARN", "CRIT"};
        const size_t lvl_idx = static_cast<size_t>(level);
        const char *lvl_str = (lvl_idx < std::size(level_strs)) ? level_strs[lvl_idx] : "UNKN";

        os << formatted_local_tp << '[' << lvl_str << "][" << tid << "]["
           << (file ? file : "?") << ':' << (func ? func : "?") << ':' << line << "] ";

        while (b < end) {
            uint8_t id = static_cast<uint8_t>(*b++);
            b = dispatch_decode(id, b, end, os);
        }
        os << '\n';
    }

   private:
    size_t m_bytes_used;
    char m_stack_buffer[MAX_LOG_LINE_SIZE];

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

    template <typename... Args>
    void encode_raw(Args... args) {
        ((has_space(sizeof(Args)) ? (std::memcpy(curr(), &args, sizeof(Args)), m_bytes_used += sizeof(Args)) : 0), ...);
    }

    template <typename T>
    void encode_with_id(T arg) {
        if (!has_space(sizeof(T) + 1)) return;
        *reinterpret_cast<uint8_t *>(curr()) = get_type_id<T>();
        m_bytes_used++;
        std::memcpy(curr(), &arg, sizeof(T));
        m_bytes_used += sizeof(T);
    }

    void encode_string(std::string_view sv) {
        constexpr size_t kStrMetaSize = 1 + sizeof(uint16_t);
        if (!has_space(kStrMetaSize)) return;
        const size_t max_chars = MAX_LOG_LINE_SIZE - m_bytes_used - kStrMetaSize;
        *reinterpret_cast<uint8_t *>(curr()) = get_type_id<const char *>();
        m_bytes_used++;

        if (sv.size() <= max_chars) {
            const uint16_t len = static_cast<uint16_t>(sv.size());
            std::memcpy(curr(), &len, sizeof(len));
            m_bytes_used += sizeof(len);
            if (len > 0) {
                std::memcpy(curr(), sv.data(), len);
                m_bytes_used += len;
            }
        } else {
            const uint16_t len = static_cast<uint16_t>(max_chars);
            std::memcpy(curr(), &len, sizeof(len));
            m_bytes_used += sizeof(len);
            if (max_chars >= 3) {
                const size_t prefix = max_chars - 3;
                if (prefix > 0) {
                    std::memcpy(curr(), sv.data(), prefix);
                    m_bytes_used += prefix;
                }
                std::memcpy(curr(), "...", 3);
                m_bytes_used += 3;
            } else if (max_chars > 0) {
                std::memcpy(curr(), sv.data(), max_chars);
                m_bytes_used += max_chars;
            }
        }
    }

    bool has_space(size_t size) const { return m_bytes_used + size <= MAX_LOG_LINE_SIZE; }
    char *curr() { return &m_stack_buffer[m_bytes_used]; }

    template <typename T>
    static T decode_raw(const char *&p) {
        T val;
        std::memcpy(&val, p, sizeof(T));
        p += sizeof(T);
        return val;
    }

    template <size_t I>
    static const char *decode_element(const char *p, const char *end, std::ostream &s) {
        using T = std::tuple_element_t<I, SupportedTypes>;
        if constexpr (std::is_same_v<T, const char *>) {
            if (static_cast<size_t>(end - p) < sizeof(uint16_t)) return end;
            uint16_t slen = 0;
            std::memcpy(&slen, p, sizeof(uint16_t));
            p += sizeof(uint16_t);
            const size_t avail = static_cast<size_t>(end - p);
            const size_t n = std::min<size_t>(slen, avail);
            s.write(p, static_cast<std::streamsize>(n)) << ' ';
            return p + n;
        } else {
            if (static_cast<size_t>(end - p) < sizeof(T)) return end;
            T val;
            std::memcpy(&val, p, sizeof(T));
            if constexpr (std::is_same_v<T, bool>) {
                s << (val ? "true " : "false ");
            } else {
                s << std::format("{} ", val);
            }
            return p + sizeof(T);
        }
    }

    static const char *dispatch_decode(uint8_t id, const char *b, const char *end, std::ostream &os) {
        using DecodeFunc = const char *(*)(const char *, const char *, std::ostream &);
        static constexpr auto table = []<size_t... I>(std::index_sequence<I...>) {
            return std::array<DecodeFunc, sizeof...(I)>{&decode_element<I>...};
        }(std::make_index_sequence<std::tuple_size_v<SupportedTypes>>{});
        if (id >= table.size()) return end;
        return table[id](b, end, os);
    }
};

// --- 文件/控制台写入器 ---
class FileWriter {
   public:
    FileWriter(std::string log_dir, std::string log_name, uint32_t roll_mb, uint32_t max_files)
        : m_roll_size(static_cast<size_t>(roll_mb) * 1024 * 1024),
          m_max_files(max_files == 0 ? 1 : max_files),
          m_base_path(std::filesystem::path(std::move(log_dir)) / std::move(log_name)),
          m_is_console(false) {
        if (!m_base_path.parent_path().empty()) {
            std::filesystem::create_directories(m_base_path.parent_path());
        }
        roll_file();
    }

    FileWriter() : m_roll_size(0), m_max_files(0), m_is_console(true) {
        m_os = &std::cout;
    }

    void write(const char *data, size_t size) {
        if (!m_os) return;
        NanoLogLine::stringify(*m_os, data, size);
        if (!m_is_console && m_ofs) {
            const auto pos = m_ofs->tellp();
            if (pos != std::ofstream::pos_type(-1)) {
                m_written = static_cast<size_t>(pos);
            }
            if (m_written >= m_roll_size) {
                roll_file();
            }
        }
    }

    void flush() {
        if (m_os) m_os->flush();
    }

   private:
    void roll_file() {
        if (m_ofs && m_ofs->is_open()) {
            m_ofs->flush();
            m_ofs->close();
        }
        m_file_num = (m_file_num % m_max_files) + 1;
        std::string path = m_base_path.string() + "." + std::to_string(m_file_num) + ".txt";
        m_ofs = std::make_unique<std::ofstream>(path, std::ios::out | std::ios::trunc);
        m_os = m_ofs.get();
        m_written = 0;
    }

    size_t m_roll_size = 0;
    uint32_t m_max_files = 0, m_file_num = 0;
    size_t m_written = 0;
    std::filesystem::path m_base_path;
    bool m_is_console;
    std::unique_ptr<std::ofstream> m_ofs;
    std::ostream *m_os = nullptr;
};

using TLSSPSCQueue = detail::SPSCVarQueueHeap;

class NanoLogger {
   public:
    NanoLogger(std::string dir, std::string name, uint32_t roll_mb, uint32_t max_files)
        : m_state(State::READY),
          m_writer(std::move(dir), std::move(name), roll_mb, max_files),
          m_thread(&NanoLogger::worker, this) {}

    NanoLogger()
        : m_state(State::READY),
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

    void register_buf(std::shared_ptr<TLSSPSCQueue> q) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_queues.push_back(std::move(q));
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

    void poll(bool drain) {
        bool did_work = false;
        do {
            did_work = false;
            std::vector<std::shared_ptr<TLSSPSCQueue>> snapshot;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                snapshot = m_queues;
            }

            std::vector<std::shared_ptr<TLSSPSCQueue>> dead_empty;
            for (auto &q : snapshot) {
                const bool dead = q->is_detached();
                while (auto *header = q->front()) {
                    did_work = true;
                    const char *data = reinterpret_cast<const char *>(header) + sizeof(TLSSPSCQueue::MsgHeader);
                    m_writer.write(data, header->size - sizeof(TLSSPSCQueue::MsgHeader));
                    q->pop();
                }
                if (dead && q->front() == nullptr) {
                    dead_empty.push_back(q);
                }
            }

            if (!dead_empty.empty()) {
                std::lock_guard<std::mutex> lock(m_mutex);
                for (const auto &q : dead_empty) {
                    std::erase(m_queues, q);
                }
            }

            if (did_work) {
                m_writer.flush();
            }
        } while (drain && did_work);
    }

    std::atomic<State> m_state;
    FileWriter m_writer;
    std::mutex m_mutex;
    std::vector<std::shared_ptr<TLSSPSCQueue>> m_queues;
    std::once_flag m_stop_once;
    alignas(detail::kCacheLineSize) std::atomic<bool> m_has_work{false};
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

    void push(const NanoLogLine &logline) {
        const uint64_t gen = g_generation.load(std::memory_order_acquire);
        if (m_gen != gen) [[unlikely]] {
            sync_logger();
        }
        if (!m_logger || !m_queue) return;

        const size_t len = logline.bytes_used();
        const bool pushed = m_queue->tryPush(static_cast<uint32_t>(len), [&](TLSSPSCQueue::MsgHeader *header) {
            char *dest = reinterpret_cast<char *>(header) + sizeof(TLSSPSCQueue::MsgHeader);
            std::memcpy(dest, logline.buffer(), len);
        });

        if (pushed) {
            m_logger->notify_work();
        } else {
            g_dropped_count.fetch_add(1, std::memory_order_relaxed);
        }
    }

   private:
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
};

namespace detail {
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

inline ThreadBuffer &get_tls_buffer() {
    static thread_local ThreadBuffer tb;
    return tb;
}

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
    void operator&(const NanoLogLine &logline) const {
        get_tls_buffer().push(logline);
    }
};

namespace detail {
struct LifetimeGuard {
    ~LifetimeGuard() { nanolog::shutdown(); }
};
inline LifetimeGuard g_lifetime_guard;
}  // namespace detail

}  // namespace nanolog

#define NANO_LOG(LEVEL) \
    !nanolog::is_logged(LEVEL) ? (void)0 : nanolog::LogVoidify() & nanolog::NanoLogLine(LEVEL, __FILE__, __func__, __LINE__)
#define LOG_INFO NANO_LOG(nanolog::LogLevel::INFO)
#define LOG_WARN NANO_LOG(nanolog::LogLevel::WARN)
#define LOG_CRIT NANO_LOG(nanolog::LogLevel::CRIT)
