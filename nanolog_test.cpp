#include "nanolog.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

void emit_from_second_tu(int id);

#define TEST_CHECK(cond)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "Check failed at " << __FILE__ << ":" << __LINE__ << ": " #cond << '\n';  \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

struct TempDirGuard {
    std::filesystem::path dir;
    explicit TempDirGuard(std::string name)
        : dir(std::filesystem::temp_directory_path() / std::move(name)) {
        std::filesystem::remove_all(dir);
    }
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

std::string format_local_date(int64_t ts_ns) {
    nanolog::detail::TimestampCache ts;
    return std::string(ts.date_for(ts_ns));
}

std::string today_date_str() {
    const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
    return format_local_date(now_ns);
}

std::filesystem::path dated_file(const std::filesystem::path& dir,
                                 std::string_view name,
                                 std::string_view date,
                                 uint32_t num) {
    return dir / (std::string(name) + "." + std::string(date) + "." + std::to_string(num) + ".txt");
}

std::filesystem::path dated_file(const std::filesystem::path& dir,
                                 std::string_view name,
                                 uint32_t num) {
    return dated_file(dir, name, today_date_str(), num);
}

std::string read_all(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    TEST_CHECK(ifs.is_open());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

size_t count_lines(const std::string& s) {
    size_t n = 0;
    for (char c : s) {
        if (c == '\n') ++n;
    }
    return n;
}

void test_types_and_truncation() {
    TempDirGuard guard("nanolog_test_types");
    nanolog::initialize(guard.dir.string(), "types", 10, 3, 1);

    int x = 42;
    char mut_buf[] = "mut_cstr";
    const char* null_cstr = nullptr;
    std::string dyn_str = "std_string_val";
    std::string_view sv = "sv_val";
    std::string_view empty_sv = "";
    std::string long_4k(4096, 'L');
    std::string huge_70k(70 * 1024, 'H');

    LOG_INFO << true << false << 'Z'
             << static_cast<int8_t>(-8) << static_cast<uint8_t>(250)
             << static_cast<int16_t>(-1600) << static_cast<uint16_t>(65000)
             << -320000 << 320000u
             << 123456789L << 987654321UL
             << -9223372036854775000LL << 18446744073709550000ULL
             << 1.5f << 3.1415926535 << 2.718281828459L;

    LOG_INFO << static_cast<const void*>(&x) << static_cast<const void*>(nullptr)
             << &x << nullptr << null_cstr << mut_buf << dyn_str << sv << empty_sv;

    LOG_INFO << "long_4k_ok" << long_4k;
    LOG_INFO << "huge_70k_trunc" << huge_70k;
    LOG_INFO << "after_long" << 777;

    const bool branch_cond = true;
    if (branch_cond)
        LOG_INFO << "if_branch_ok";
    else
        LOG_WARN << "if_branch_bad";

    emit_from_second_tu(99);

    nanolog::flush();
    std::string content = read_all(dated_file(guard.dir, "types", 1));
    TEST_CHECK(count_lines(content) == 8);
    TEST_CHECK(content.find("true false Z -8 250 -1600 65000 -320000 320000 123456789 987654321 -9223372036854775000 18446744073709550000") != std::string::npos);
    TEST_CHECK(content.find("3.1415926535") != std::string::npos);
    TEST_CHECK(content.find("nullptr (null) mut_cstr std_string_val sv_val") != std::string::npos);
    TEST_CHECK(content.find(long_4k) != std::string::npos);
    TEST_CHECK(content.find("huge_70k_trunc ") != std::string::npos);
    TEST_CHECK(content.find("...") != std::string::npos);
    TEST_CHECK(content.find("after_long 777") != std::string::npos);
    TEST_CHECK(content.find("if_branch_ok") != std::string::npos);
    TEST_CHECK(content.find("second_tu_info 99") != std::string::npos);
    TEST_CHECK(content.find("second_tu_warn 198") != std::string::npos);

    nanolog::shutdown();
    std::cout << "test_types_and_truncation pass!\n";
}

void test_reinit_levels_and_max_files_per_day_zero() {
    LOG_INFO << "before_init_ignored";

    TempDirGuard guard1("nanolog_test_reinit1");
    nanolog::set_log_level(nanolog::LogLevel::WARN);
    nanolog::initialize(guard1.dir.string(), "reinit1", 10, 0, 1);

    LOG_INFO << "should_be_filtered";
    LOG_WARN << "warn_line_1";
    nanolog::set_log_level(nanolog::LogLevel::INFO);
    LOG_INFO << "info_line_2";
    nanolog::flush();

    std::string c1 = read_all(dated_file(guard1.dir, "reinit1", 1));
    TEST_CHECK(count_lines(c1) == 2);
    TEST_CHECK(c1.find("should_be_filtered") == std::string::npos);
    TEST_CHECK(c1.find("warn_line_1") != std::string::npos);
    TEST_CHECK(c1.find("info_line_2") != std::string::npos);

    nanolog::shutdown();
    LOG_ERR << "after_shutdown_ignored";

    TempDirGuard guard2("nanolog_test_reinit2");
    nanolog::initialize(guard2.dir.string(), "reinit2", 10, 2, 1);
    for (int i = 0; i < 50; ++i) {
        LOG_INFO << "round2_msg" << i;
    }
    nanolog::shutdown();

    std::string c2 = read_all(dated_file(guard2.dir, "reinit2", 1));
    TEST_CHECK(count_lines(c2) == 50);
    TEST_CHECK(c2.find("round2_msg 49") != std::string::npos);
    std::cout << "test_reinit_levels_and_max_files_per_day_zero pass!\n";
}

void test_short_lived_threads_no_loss() {
    TempDirGuard guard("nanolog_test_threads");
    nanolog::initialize(guard.dir.string(), "threads", 10, 3, 2);

    const uint64_t dropped_before = nanolog::dropped_count();
    constexpr int kThreads = 8;
    constexpr int kPerThread = 500;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([t] {
            for (int i = 0; i < kPerThread; ++i) {
                LOG_INFO << "tid" << t << "seq" << i;
            }
        });
    }
    for (auto& th : workers) {
        th.join();
    }
    nanolog::shutdown();

    std::string content = read_all(dated_file(guard.dir, "threads", 1));
    TEST_CHECK(count_lines(content) == static_cast<size_t>(kThreads * kPerThread));
    TEST_CHECK(nanolog::dropped_count() == dropped_before);
    std::cout << "test_short_lived_threads_no_loss pass!\n";
}

void test_roll_real_bytes() {
    TempDirGuard guard("nanolog_test_roll");
    nanolog::initialize(guard.dir.string(), "roll", 1, 3, 4);

    for (int i = 0; i < 15000; ++i) {
        LOG_INFO << "rolling_payload_idx" << i << "extra_text_padding_1234567890";
    }
    nanolog::shutdown();

    auto f1 = dated_file(guard.dir, "roll", 1);
    auto f2 = dated_file(guard.dir, "roll", 2);
    TEST_CHECK(std::filesystem::exists(f1));
    TEST_CHECK(std::filesystem::exists(f2));
    auto sz1 = std::filesystem::file_size(f1);
    TEST_CHECK(sz1 >= 1024ULL * 1024ULL);
    TEST_CHECK(sz1 < 1024ULL * 1024ULL + 1024ULL);
    std::cout << "test_roll_real_bytes pass! roll.<date>.1.txt=" << sz1 << " bytes\n";
}

void test_restart_resume_no_overwrite() {
    // 场景 A: 未满文件重启续写，历史日志不丢失
    {
        TempDirGuard guard("nanolog_test_resume_a");
        nanolog::initialize(guard.dir.string(), "app", 10, 3, 1);
        for (int i = 0; i < 50; ++i) {
            LOG_INFO << "session1_msg" << i;
        }
        nanolog::shutdown();

        nanolog::initialize(guard.dir.string(), "app", 10, 3, 1);
        for (int i = 0; i < 50; ++i) {
            LOG_INFO << "session2_msg" << i;
        }
        nanolog::shutdown();

        std::string content = read_all(dated_file(guard.dir, "app", 1));
        TEST_CHECK(count_lines(content) == 100);
        TEST_CHECK(content.find("session1_msg 0") != std::string::npos);
        TEST_CHECK(content.find("session1_msg 49") != std::string::npos);
        TEST_CHECK(content.find("session2_msg 0") != std::string::npos);
        TEST_CHECK(content.find("session2_msg 49") != std::string::npos);
    }

    // 场景 B: 跨文件滚动后重启，保留 .1.txt 并续写 .2.txt
    {
        TempDirGuard guard("nanolog_test_resume_b");
        nanolog::initialize(guard.dir.string(), "app", 1, 3, 4);
        for (int i = 0; i < 10000; ++i) {
            LOG_INFO << "resume_roll_payload" << i << "extra_padding_0123456789";
        }
        nanolog::shutdown();

        const auto f1 = dated_file(guard.dir, "app", 1);
        const auto f2 = dated_file(guard.dir, "app", 2);
        TEST_CHECK(std::filesystem::exists(f1));
        TEST_CHECK(std::filesystem::exists(f2));
        TEST_CHECK(!std::filesystem::exists(dated_file(guard.dir, "app", 3)));
        const auto f1_size_before = std::filesystem::file_size(f1);
        const auto f2_size_before = std::filesystem::file_size(f2);
        TEST_CHECK(f2_size_before < 1024ULL * 1024ULL);
        const size_t f2_lines_before = count_lines(read_all(f2));

        nanolog::initialize(guard.dir.string(), "app", 1, 3, 4);
        for (int i = 0; i < 20; ++i) {
            LOG_INFO << "after_restart" << i;
        }
        nanolog::shutdown();

        TEST_CHECK(std::filesystem::file_size(f1) == f1_size_before);
        std::string f2_content = read_all(f2);
        TEST_CHECK(count_lines(f2_content) == f2_lines_before + 20);
        TEST_CHECK(f2_content.find("after_restart 19") != std::string::npos);
    }

    // 场景 C: 最新文件已达滚动上限时重启，直接滚入下一编号
    {
        TempDirGuard guard("nanolog_test_resume_c");
        std::filesystem::create_directories(guard.dir);
        const auto f1 = dated_file(guard.dir, "app", 1);
        {
            std::ofstream ofs(f1, std::ios::binary);
            std::string full_block(1024ULL * 1024ULL + 128ULL, 'Z');
            ofs.write(full_block.data(), static_cast<std::streamsize>(full_block.size()));
        }
        const auto f1_size_before = std::filesystem::file_size(f1);

        nanolog::initialize(guard.dir.string(), "app", 1, 3, 1);
        for (int i = 0; i < 5; ++i) {
            LOG_INFO << "rolled_on_restart" << i;
        }
        nanolog::shutdown();

        TEST_CHECK(std::filesystem::file_size(f1) == f1_size_before);
        std::string f2_content = read_all(dated_file(guard.dir, "app", 2));
        TEST_CHECK(count_lines(f2_content) == 5);
        TEST_CHECK(f2_content.find("rolled_on_restart 4") != std::string::npos);
    }

    std::cout << "test_restart_resume_no_overwrite pass!\n";
}

void test_all_log_levels() {
    TempDirGuard guard("nanolog_test_levels");
    nanolog::set_log_level(nanolog::LogLevel::DEBUG);
    nanolog::initialize(guard.dir.string(), "levels", 10, 2, 1);

    LOG_DEBUG << "stream_debug";
    LOG_INFO << "stream_info";
    LOG_WARN << "stream_warn";
    LOG_ERR << "stream_err";

#if NANOLOG_HAS_STD_FORMAT
    LOG_DEBUG_FMT("fmt_debug {}", 1);
    LOG_INFO_FMT("fmt_info {}", 2);
    LOG_WARN_FMT("fmt_warn {}", 3);
    LOG_ERR_FMT("fmt_err {}", 4);
#endif

    nanolog::set_log_level(nanolog::LogLevel::ERR);
    LOG_WARN << "filtered_warn";
    LOG_ERR << "kept_error";

    nanolog::shutdown();
    // 恢复默认 INFO 以免影响后续测试
    nanolog::set_log_level(nanolog::LogLevel::INFO);

    std::string content = read_all(dated_file(guard.dir, "levels", 1));
#if NANOLOG_HAS_STD_FORMAT
    TEST_CHECK(count_lines(content) == 9);
    TEST_CHECK(content.find("fmt_info 2") != std::string::npos);
    TEST_CHECK(content.find("fmt_warn 3") != std::string::npos);
    TEST_CHECK(content.find("fmt_err 4") != std::string::npos);
#else
    TEST_CHECK(count_lines(content) == 5);
#endif
    TEST_CHECK(content.find("[DEBUG]") != std::string::npos && content.find("stream_debug") != std::string::npos);
    TEST_CHECK(content.find("[INFO]") != std::string::npos && content.find("stream_info") != std::string::npos);
    TEST_CHECK(content.find("[WARN]") != std::string::npos && content.find("stream_warn") != std::string::npos);
    TEST_CHECK(content.find("[ERR]") != std::string::npos && content.find("kept_error") != std::string::npos);
    TEST_CHECK(content.find("filtered_warn") == std::string::npos);
    std::cout << "test_all_log_levels pass!\n";
}

void test_timestamp_and_float_format() {
    TempDirGuard guard("nanolog_test_fmt");
    nanolog::initialize(guard.dir.string(), "fmt", 10, 3, 1);

    LOG_INFO << "fp_check" << (10.1 * 31299) << 0.1f << 1e-9 << 123456.789;
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    LOG_WARN << "next_sec";
    nanolog::shutdown();

    std::string content = read_all(dated_file(guard.dir, "fmt", 1));
    TEST_CHECK(count_lines(content) == 2);
    auto pos1 = content.find(']');
    TEST_CHECK(pos1 == 30);
    TEST_CHECK(content[0] == '[' && content[5] == '-' && content[8] == '-' && content[11] == ' ');
    TEST_CHECK(content[14] == ':' && content[17] == ':' && content[20] == '.');
    TEST_CHECK(content.find("[INFO][") != std::string::npos);
    TEST_CHECK(content.find("nanolog_test.cpp:test_timestamp_and_float_format:") != std::string::npos);
    TEST_CHECK(content.find("fp_check 316119.89999999997 0.1 1e-09 123456.789") != std::string::npos);

    auto line2_pos = content.find('\n') + 1;
    TEST_CHECK(content.find("[WARN][", line2_pos) != std::string::npos);
    TEST_CHECK(content.find("next_sec", line2_pos) != std::string::npos);
    std::cout << "test_timestamp_and_float_format pass!\n";
}

#if NANOLOG_HAS_STD_FORMAT
void test_fmt_macro() {
    TempDirGuard guard("nanolog_test_fmt_macro");
    nanolog::set_log_level(nanolog::LogLevel::WARN);
    nanolog::initialize(guard.dir.string(), "fmt_macro", 10, 3, 1);

    int filtered_calls = 0;
    LOG_INFO_FMT("should_skip {}", ++filtered_calls);
    TEST_CHECK(filtered_calls == 0);

    nanolog::set_log_level(nanolog::LogLevel::INFO);
    int x = 100;
    const char* null_p = nullptr;
    char mut_str[] = "mut_fmt";
    std::string dyn = "dyn_fmt";
    std::string_view sv = "sv_fmt";
    std::string long_4k(4096, 'B');
    std::string huge_70k(70 * 1024, 'C');

    LOG_INFO_FMT("plain {{}}");
    LOG_INFO_FMT("mix i={} f={:.2f} b={} s={} mut={} sv={} null={} ptr={}",
                 42, 3.14159, true, dyn, mut_str, sv, null_p, &x);
    LOG_WARN_FMT("ptr_null={}", nullptr);
    LOG_ERR_FMT("long4k={}", long_4k);
    LOG_ERR_FMT("huge70k={}", huge_70k);

    const bool branch_cond = true;
    if (branch_cond)
        LOG_INFO_FMT("branch_fmt {}", 7);
    else
        LOG_WARN_FMT("branch_bad {}", 8);

    nanolog::shutdown();
    std::string content = read_all(dated_file(guard.dir, "fmt_macro", 1));
    TEST_CHECK(count_lines(content) == 6);
    TEST_CHECK(content.find("plain {}") != std::string::npos);
    TEST_CHECK(content.find("mix i=42 f=3.14 b=true s=dyn_fmt mut=mut_fmt sv=sv_fmt null=(null) ptr=0x") != std::string::npos);
    TEST_CHECK(content.find("ptr_null=0x0") != std::string::npos);
    TEST_CHECK(content.find("long4k=" + long_4k) != std::string::npos);
    TEST_CHECK(content.find("huge70k=CCC") != std::string::npos);
    TEST_CHECK(content.find("...") != std::string::npos);
    TEST_CHECK(content.find("branch_fmt 7") != std::string::npos);
    std::cout << "test_fmt_macro pass!\n";
}
#endif

void test_reentrant_and_exception_recovery() {
    TempDirGuard guard("nanolog_test_reentrant");
    nanolog::initialize(guard.dir.string(), "reentrant", 10, 3, 1);

    auto inner_log = []() -> int {
        LOG_INFO << "inner_stream" << 1;
#if NANOLOG_HAS_STD_FORMAT
        LOG_WARN_FMT("inner_fmt {}", 2);
#endif
        return 3;
    };

    auto thrower = []() -> int {
        LOG_INFO << "before_throw_inner";
        throw std::runtime_error("boom");
    };

    LOG_INFO << "outer_before" << inner_log() << "outer_after";

    bool caught = false;
    try {
        LOG_INFO << "incomplete_outer" << thrower();
    } catch (const std::runtime_error&) {
        caught = true;
    }
    TEST_CHECK(caught);

    LOG_INFO << "after_exception_ok" << 999;
#if NANOLOG_HAS_STD_FORMAT
    LOG_INFO_FMT("after_exception_fmt {}", 1000);
#endif
    nanolog::shutdown();

    std::string content = read_all(dated_file(guard.dir, "reentrant", 1));
#if NANOLOG_HAS_STD_FORMAT
    TEST_CHECK(count_lines(content) == 6);
    TEST_CHECK(content.find("inner_fmt 2") != std::string::npos);
    TEST_CHECK(content.find("after_exception_fmt 1000") != std::string::npos);
#else
    TEST_CHECK(count_lines(content) == 4);
#endif
    TEST_CHECK(content.find("outer_before 3 outer_after") != std::string::npos);
    TEST_CHECK(content.find("inner_stream 1") != std::string::npos);
    TEST_CHECK(content.find("before_throw_inner") != std::string::npos);
    TEST_CHECK(content.find("incomplete_outer") == std::string::npos);
    TEST_CHECK(content.find("after_exception_ok 999") != std::string::npos);
    std::cout << "test_reentrant_and_exception_recovery pass!\n";
}

void test_dropped_count_on_full_queue() {
    TempDirGuard guard("nanolog_test_drop");
    // queue_mb = 0 -> blk_cnt 钳位到 2 (8 bytes)，必然容纳不下任何日志，且 initialize 会重置 dropped_count
    nanolog::initialize(guard.dir.string(), "drop", 10, 2, 0);
    TEST_CHECK(nanolog::dropped_count() == 0);
    for (int i = 0; i < 10; ++i) {
        LOG_INFO << "drop_stream" << i;
#if NANOLOG_HAS_STD_FORMAT
        LOG_INFO_FMT("drop_fmt {}", i);
#else
        LOG_INFO << "drop_stream2" << i;
#endif
    }
    nanolog::shutdown();
    const uint64_t dropped = nanolog::dropped_count();
    TEST_CHECK(dropped == 20);
    std::string content = read_all(dated_file(guard.dir, "drop", 1));
    uint64_t reported_sum = 0;
    size_t pos = 0;
    constexpr std::string_view kDropPrefix = "[WARN][nanolog] dropped ";
    while ((pos = content.find(kDropPrefix, pos)) != std::string::npos) {
        pos += kDropPrefix.size();
        const size_t msg_pos = content.find(" log messages (total: ", pos);
        TEST_CHECK(msg_pos != std::string::npos);
        const uint64_t delta = std::stoull(content.substr(pos, msg_pos - pos));
        const size_t total_start = msg_pos + std::string_view(" log messages (total: ").size();
        const size_t total_end = content.find(')', total_start);
        TEST_CHECK(total_end != std::string::npos);
        const uint64_t total = std::stoull(content.substr(total_start, total_end - total_start));
        TEST_CHECK(delta > 0);
        reported_sum += delta;
        TEST_CHECK(total == reported_sum);
        pos = total_end;
    }
    TEST_CHECK(reported_sum == 20);
    std::cout << "test_dropped_count_on_full_queue pass! dropped=" << dropped << "\n";
}

void test_overflow_block_policy() {
    TempDirGuard guard("nanolog_test_block");
    nanolog::set_overflow_policy(nanolog::OverflowPolicy::BLOCK);
    TEST_CHECK(nanolog::overflow_policy() == nanolog::OverflowPolicy::BLOCK);

    // 1MB 队列 + 每条 ~2KB，4 线程共写 ~8MB，必定打满队列并阻塞等待消费者腾空，实现零丢失
    nanolog::initialize(guard.dir.string(), "block", 32, 2, 1);
    constexpr int kThreads = 4;
    constexpr int kPerThread = 1000;
    std::vector<std::thread> ths;
    ths.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        ths.emplace_back([t] {
            std::string pad(2000, static_cast<char>('A' + t));
            for (int i = 0; i < kPerThread; ++i) {
                LOG_INFO << "blk" << t << i << pad;
            }
        });
    }
    for (auto& th : ths) th.join();
    nanolog::shutdown();

    TEST_CHECK(nanolog::dropped_count() == 0);
    std::string content = read_all(dated_file(guard.dir, "block", 1));
    TEST_CHECK(count_lines(content) == static_cast<size_t>(kThreads * kPerThread));

    // 同时验证 queue_mb = 0 在 BLOCK 模式下因 max_payload_size() == 0 不会死锁
    TempDirGuard guard0("nanolog_test_block_zero");
    nanolog::initialize(guard0.dir.string(), "blk0", 10, 2, 0);
    LOG_INFO << "too_big_for_tiny_queue" << 1;
    nanolog::shutdown();
    TEST_CHECK(nanolog::dropped_count() == 1);

    nanolog::set_overflow_policy(nanolog::OverflowPolicy::DROP);
    TEST_CHECK(nanolog::overflow_policy() == nanolog::OverflowPolicy::DROP);
    std::cout << "test_overflow_block_policy pass!\n";
}

void test_roll_zero_and_unwritable_dir() {
    // 1. roll_mb = 0 应钳位为 1MB，而不是逐行截断
    {
        TempDirGuard guard("nanolog_test_roll0");
        nanolog::initialize(guard.dir.string(), "roll0", 0, 2, 1);
        for (int i = 0; i < 100; ++i) {
            LOG_INFO << "roll_zero_line" << i;
        }
        nanolog::shutdown();
        std::string content = read_all(dated_file(guard.dir, "roll0", 1));
        TEST_CHECK(count_lines(content) == 100);
    }

    // 2. 文件打开失败（父路径指向普通文件）不应抛异常、不崩溃、不无限积压缓冲区
    {
        TempDirGuard guard("nanolog_test_unwritable");
        std::filesystem::create_directories(guard.dir);
        auto blocker = guard.dir / "blocker_file";
        {
            std::ofstream ofs(blocker);
            ofs << "block";
        }
        auto bad_dir = blocker / "sub";
        nanolog::initialize(bad_dir.string(), "bad", 1, 2, 2);
        std::string pad(200, 'X');
        for (int i = 0; i < 5000; ++i) {
            LOG_INFO << "unwritable" << i << pad;
        }
        nanolog::flush();
        nanolog::shutdown();
    }
    std::cout << "test_roll_zero_and_unwritable_dir pass!\n";
}

void test_multi_queue_timestamp_merge() {
    TempDirGuard guard("nanolog_test_merge");
    nanolog::initialize(guard.dir.string(), "merge", 32, 3, 4);

    const uint64_t dropped_before = nanolog::dropped_count();
    constexpr int kThreads = 4;
    constexpr int kPerThread = 5000;
    std::vector<std::thread> ths;
    ths.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        ths.emplace_back([t] {
            for (int i = 0; i < kPerThread; ++i) {
#if NANOLOG_HAS_STD_FORMAT
                LOG_INFO_FMT("t={} i={}", t, i);
#else
                LOG_INFO << ("t=" + std::to_string(t) + " i=" + std::to_string(i));
#endif
            }
        });
    }
    for (auto& th : ths) th.join();
    nanolog::shutdown();

    TEST_CHECK(nanolog::dropped_count() == dropped_before);
    std::string content = read_all(dated_file(guard.dir, "merge", 1));
    TEST_CHECK(count_lines(content) == static_cast<size_t>(kThreads * kPerThread));

    std::array<int, kThreads> expected{};
    size_t pos = 0;
    int switches = 0;
    int last_tid = -1;
    while (pos < content.size()) {
        size_t eol = content.find('\n', pos);
        if (eol == std::string::npos) break;
        std::string_view line(content.data() + pos, eol - pos);
        size_t tpos = line.find("t=");
        size_t ipos = line.find(" i=");
        TEST_CHECK(tpos != std::string_view::npos && ipos != std::string_view::npos);
        int tid = std::stoi(std::string(line.substr(tpos + 2, ipos - (tpos + 2))));
        int seq = std::stoi(std::string(line.substr(ipos + 3)));
        TEST_CHECK(tid >= 0 && tid < kThreads);
        TEST_CHECK(seq == expected[static_cast<size_t>(tid)]);
        expected[static_cast<size_t>(tid)]++;
        if (last_tid != -1 && tid != last_tid) ++switches;
        last_tid = tid;
        pos = eol + 1;
    }
    for (int c : expected) {
        TEST_CHECK(c == kPerThread);
    }
    TEST_CHECK(switches > 10);
    std::cout << "test_multi_queue_timestamp_merge pass! interleaves=" << switches << "\n";
}

void test_thread_name_and_os_tid() {
    auto extract_tid = [](std::string_view line) -> std::string_view {
        const size_t p1 = line.find("[INFO][");
        TEST_CHECK(p1 != std::string_view::npos);
        const size_t start = p1 + 7;
        const size_t end = line.find(']', start);
        TEST_CHECK(end != std::string_view::npos);
        return line.substr(start, end - start);
    };

    // 1. 默认输出应为十进制数字 OS TID，支持运行中动态改名及空串还原
    {
        TempDirGuard guard("nanolog_test_tname1");
        nanolog::initialize(guard.dir.string(), "tname1", 10, 2, 1);

        LOG_INFO << "line1_os_tid";
        nanolog::flush();

        nanolog::set_thread_name("io-main");
        LOG_INFO << "line2_named";
        nanolog::flush();

        nanolog::set_thread_name("");
        LOG_INFO << "line3_restored";
        nanolog::shutdown();

        std::string content = read_all(dated_file(guard.dir, "tname1", 1));
        TEST_CHECK(count_lines(content) == 3);
        const size_t eol1 = content.find('\n');
        const size_t eol2 = content.find('\n', eol1 + 1);
        const std::string_view tid1 = extract_tid(std::string_view(content).substr(0, eol1));
        const std::string_view tid2 = extract_tid(std::string_view(content).substr(eol1 + 1, eol2 - eol1 - 1));
        const std::string_view tid3 = extract_tid(std::string_view(content).substr(eol2 + 1));

        TEST_CHECK(!tid1.empty());
        for (char c : tid1) TEST_CHECK(c >= '0' && c <= '9');
        TEST_CHECK(tid2 == "io-main");
        TEST_CHECK(tid3 == tid1);
    }

    // 2. initialize 前设名、多线程各自独立线程名，以及二次 initialize 后继承自定义线程名
    {
        TempDirGuard guard("nanolog_test_tname2");
        nanolog::set_thread_name("pre-init-main");
        nanolog::initialize(guard.dir.string(), "tname2", 10, 2, 1);
        LOG_INFO << "main_before_reinit";

        std::thread t0([] {
            nanolog::set_thread_name("worker-0");
            LOG_INFO << "from_w0";
        });
        std::thread t1([] {
            nanolog::set_thread_name("worker-1");
            LOG_INFO << "from_w1";
        });
        t0.join();
        t1.join();
        nanolog::shutdown();

        std::string c1 = read_all(dated_file(guard.dir, "tname2", 1));
        TEST_CHECK(c1.find("[INFO][pre-init-main][") != std::string::npos);
        TEST_CHECK(c1.find("[INFO][worker-0][") != std::string::npos);
        TEST_CHECK(c1.find("[INFO][worker-1][") != std::string::npos);

        TempDirGuard guard_reinit("nanolog_test_tname3");
        nanolog::initialize(guard_reinit.dir.string(), "tname3", 10, 2, 1);
        LOG_INFO << "main_after_reinit";
        nanolog::shutdown();

        std::string c2 = read_all(dated_file(guard_reinit.dir, "tname3", 1));
        TEST_CHECK(c2.find("[INFO][pre-init-main][") != std::string::npos);
        nanolog::set_thread_name("");
    }

    std::cout << "test_thread_name_and_os_tid pass!\n";
}

void test_daily_rollover() {
    TempDirGuard guard("nanolog_test_daily");
    const int64_t day1_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    const int64_t day2_ns = day1_ns + 36LL * 3600LL * 1'000'000'000LL;
    const std::string day1 = format_local_date(day1_ns);
    const std::string day2 = format_local_date(day2_ns);
    TEST_CHECK(day2 > day1);

    {
        static const std::string kDay1Payload = "day1_payload_" + std::string(180, 'D');
        static const std::string kDay2Payload = "day2_payload_" + std::string(180, 'E');
        static const std::string kStragglerPayload = "day1_straggler_" + std::string(180, 'S');
        constexpr nanolog::detail::DecodeFn kLiteralDecode =
            [](std::string& out, const char*, const char*, const char* fmt) {
                if (fmt) out.append(fmt);
            };
        static const nanolog::detail::LogSite site_d1{
            "daily.cpp", "test_daily_rollover", 1, nanolog::LogLevel::INFO, kDay1Payload.c_str(), kLiteralDecode};
        static const nanolog::detail::LogSite site_d2{
            "daily.cpp", "test_daily_rollover", 2, nanolog::LogLevel::INFO, kDay2Payload.c_str(), kLiteralDecode};
        static const nanolog::detail::LogSite site_straggler{
            "daily.cpp", "test_daily_rollover", 3, nanolog::LogLevel::INFO, kStragglerPayload.c_str(), kLiteralDecode};

        auto make_pkt = [](int64_t ts_ns, const nanolog::detail::LogSite* site) {
            std::array<char, sizeof(nanolog::detail::LogHeader)> buf{};
            const nanolog::detail::LogHeader hdr{ts_ns, site};
            std::memcpy(buf.data(), &hdr, sizeof(hdr));
            return buf;
        };

        nanolog::detail::FileWriter writer(guard.dir.string(), "daily", 1, 2);

        // 1. day1 写入约 1.35MB，从 daily.<day1>.1.txt 滚入 daily.<day1>.2.txt
        const auto pkt_d1 = make_pkt(day1_ns, &site_d1);
        for (int i = 0; i < 5000; ++i) {
            writer.write("w0", pkt_d1.data(), pkt_d1.size());
        }
        writer.flush();

        const auto d1_f1 = dated_file(guard.dir, "daily", day1, 1);
        const auto d1_f2 = dated_file(guard.dir, "daily", day1, 2);
        TEST_CHECK(std::filesystem::exists(d1_f1));
        TEST_CHECK(std::filesystem::exists(d1_f2));
        TEST_CHECK(!std::filesystem::exists(dated_file(guard.dir, "daily", day1, 3)));
        const auto d1_f1_size = std::filesystem::file_size(d1_f1);
        const auto d1_f2_size = std::filesystem::file_size(d1_f2);
        TEST_CHECK(d1_f1_size >= 1024ULL * 1024ULL);
        TEST_CHECK(d1_f2_size > 0 && d1_f2_size < 1024ULL * 1024ULL);

        // 2. 跨日切到 day2，必须从 daily.<day2>.1.txt 重新编号，且不修改 day1 文件
        const auto pkt_d2 = make_pkt(day2_ns, &site_d2);
        for (int i = 0; i < 3; ++i) {
            writer.write("w0", pkt_d2.data(), pkt_d2.size());
        }
        writer.flush();

        const auto d2_f1 = dated_file(guard.dir, "daily", day2, 1);
        const auto d2_f2 = dated_file(guard.dir, "daily", day2, 2);
        TEST_CHECK(std::filesystem::exists(d2_f1));
        TEST_CHECK(!std::filesystem::exists(d2_f2));
        TEST_CHECK(!std::filesystem::exists(dated_file(guard.dir, "daily", day1, 3)));
        TEST_CHECK(std::filesystem::file_size(d1_f1) == d1_f1_size);
        TEST_CHECK(std::filesystem::file_size(d1_f2) == d1_f2_size);
        TEST_CHECK(read_all(d1_f2).find("day2_payload_") == std::string::npos);
        TEST_CHECK(count_lines(read_all(d2_f1)) == 3);

        // 3. 乱序旧日期消息落入当前 day2 文件，不切回也不破坏 day1
        const auto pkt_straggler = make_pkt(day1_ns, &site_straggler);
        writer.write("w0", pkt_straggler.data(), pkt_straggler.size());
        writer.flush();

        TEST_CHECK(std::filesystem::file_size(d1_f1) == d1_f1_size);
        TEST_CHECK(std::filesystem::file_size(d1_f2) == d1_f2_size);
        const std::string d2_f1_after_straggler = read_all(d2_f1);
        TEST_CHECK(count_lines(d2_f1_after_straggler) == 4);
        TEST_CHECK(d2_f1_after_straggler.find("day1_straggler_") != std::string::npos);

        // 4. 在 day2 继续写超过 2.2MB，验证当天的 max_files_per_day = 2 循环复用且 day1 文件完好
        for (int i = 0; i < 10000; ++i) {
            writer.write("w0", pkt_d2.data(), pkt_d2.size());
        }
        writer.flush();

        TEST_CHECK(std::filesystem::exists(d2_f1));
        TEST_CHECK(std::filesystem::exists(d2_f2));
        TEST_CHECK(!std::filesystem::exists(dated_file(guard.dir, "daily", day2, 3)));
        TEST_CHECK(std::filesystem::file_size(d1_f1) == d1_f1_size);
        TEST_CHECK(std::filesystem::file_size(d1_f2) == d1_f2_size);
    }

    std::cout << "test_daily_rollover pass! day1=" << day1 << " day2=" << day2 << "\n";
}

void bench_throughput_and_latency() {
    TempDirGuard guard("nanolog_test_bench");
    nanolog::initialize(guard.dir.string(), "bench", 64, 4, 16);

    for (int i = 0; i < 1000; ++i) {
        LOG_INFO << "warmup" << i;
    }
    nanolog::flush();

    constexpr int kSingleCount = 200'000;

    // 1. 流式接口基准
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < kSingleCount; ++i) {
        LOG_INFO << "hello" << i << "world" << 10.1 * i << 'x';
    }
    auto t1 = std::chrono::steady_clock::now();
    nanolog::flush();
    auto t2 = std::chrono::steady_clock::now();

    double stream_front_ns = static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()) / kSingleCount;
    double stream_e2e_ms = static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(t2 - t0).count()) / 1000.0;
    std::cout << "[bench 1T stream] " << kSingleCount << " msgs: frontend=" << stream_front_ns
              << " ns/msg, e2e=" << stream_e2e_ms << " ms (" << (kSingleCount / (stream_e2e_ms / 1000.0)) << " msgs/s)\n";

#if NANOLOG_HAS_STD_FORMAT
    // 2. FMT 编译期格式化基准
    auto f0 = std::chrono::steady_clock::now();
    for (int i = 0; i < kSingleCount; ++i) {
        LOG_INFO_FMT("hello {} world {} {}", i, 10.1 * i, 'x');
    }
    auto f1 = std::chrono::steady_clock::now();
    nanolog::flush();
    auto f2 = std::chrono::steady_clock::now();

    double fmt_front_ns = static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(f1 - f0).count()) / kSingleCount;
    double fmt_e2e_ms = static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(f2 - f0).count()) / 1000.0;
    std::cout << "[bench 1T fmt]    " << kSingleCount << " msgs: frontend=" << fmt_front_ns
              << " ns/msg, e2e=" << fmt_e2e_ms << " ms (" << (kSingleCount / (fmt_e2e_ms / 1000.0)) << " msgs/s)\n";
#endif

    // 3. 4 线程并发压测
    constexpr int kThreads = 4;
    constexpr int kPerThread = 100'000;
    const uint64_t dropped_before = nanolog::dropped_count();
    auto m0 = std::chrono::steady_clock::now();
    std::vector<std::thread> ths;
    ths.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        ths.emplace_back([t] {
            for (int i = 0; i < kPerThread; ++i) {
#if NANOLOG_HAS_STD_FORMAT
                LOG_INFO_FMT("mt {} idx {} {}", t, i, 3.14 * i);
#else
                LOG_INFO << "mt" << t << "idx" << i << (3.14 * i);
#endif
            }
        });
    }
    for (auto& th : ths) th.join();
    auto m1 = std::chrono::steady_clock::now();
    nanolog::shutdown();
    auto m2 = std::chrono::steady_clock::now();

    TEST_CHECK(nanolog::dropped_count() == dropped_before);
    double mt_front_ns = static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(m1 - m0).count()) / (kThreads * kPerThread);
    double mt_e2e_ms = static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(m2 - m0).count()) / 1000.0;
#if NANOLOG_HAS_STD_FORMAT
    std::cout << "[bench 4T fmt]    " << (kThreads * kPerThread) << " msgs: frontend_amortized=" << mt_front_ns
              << " ns/msg, e2e=" << mt_e2e_ms << " ms\n";
#else
    std::cout << "[bench 4T stream] " << (kThreads * kPerThread) << " msgs: frontend_amortized=" << mt_front_ns
              << " ns/msg, e2e=" << mt_e2e_ms << " ms\n";
#endif
}

}  // namespace

int main() {
    test_types_and_truncation();
    test_reinit_levels_and_max_files_per_day_zero();
    test_short_lived_threads_no_loss();
    test_roll_real_bytes();
    test_restart_resume_no_overwrite();
    test_all_log_levels();
    test_timestamp_and_float_format();
#if NANOLOG_HAS_STD_FORMAT
    test_fmt_macro();
#endif
    test_reentrant_and_exception_recovery();
    test_dropped_count_on_full_queue();
    test_overflow_block_policy();
    test_roll_zero_and_unwritable_dir();
    test_multi_queue_timestamp_merge();
    test_thread_name_and_os_tid();
    test_daily_rollover();
    bench_throughput_and_latency();
    std::cout << "all P2 nanolog tests pass!\n";
}
