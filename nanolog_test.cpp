#include "nanolog.hpp"

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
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
    std::string long_str(1024, 'A');

    LOG_INFO << true << false << 'Z'
             << static_cast<int8_t>(-8) << static_cast<uint8_t>(250)
             << static_cast<int16_t>(-1600) << static_cast<uint16_t>(65000)
             << -320000 << 320000u
             << 123456789L << 987654321UL
             << -9223372036854775000LL << 18446744073709550000ULL
             << 1.5f << 3.1415926535 << 2.718281828459L;

    LOG_INFO << static_cast<const void*>(&x) << static_cast<const void*>(nullptr)
             << &x << nullptr << null_cstr << mut_buf << dyn_str << sv << empty_sv;

    LOG_INFO << "long_prefix" << long_str;
    LOG_INFO << "after_long" << 777;

    if (true)
        LOG_INFO << "if_branch_ok";
    else
        LOG_WARN << "if_branch_bad";

    emit_from_second_tu(99);

    nanolog::flush();
    std::string content = read_all(guard.dir / "types.1.txt");
    TEST_CHECK(count_lines(content) == 7);
    TEST_CHECK(content.find("true false Z -8 250 -1600 65000 -320000 320000 123456789 987654321 -9223372036854775000 18446744073709550000") != std::string::npos);
    TEST_CHECK(content.find("3.1415926535") != std::string::npos);
    TEST_CHECK(content.find("nullptr (null) mut_cstr std_string_val sv_val") != std::string::npos);
    TEST_CHECK(content.find("...") != std::string::npos);
    TEST_CHECK(content.find("after_long 777") != std::string::npos);
    TEST_CHECK(content.find("if_branch_ok") != std::string::npos);
    TEST_CHECK(content.find("second_tu_info 99") != std::string::npos);
    TEST_CHECK(content.find("second_tu_warn 198") != std::string::npos);

    nanolog::shutdown();
    std::cout << "test_types_and_truncation pass!\n";
}

void test_reinit_levels_and_max_files_zero() {
    LOG_INFO << "before_init_ignored";

    TempDirGuard guard1("nanolog_test_reinit1");
    nanolog::set_log_level(nanolog::LogLevel::WARN);
    nanolog::initialize(guard1.dir.string(), "reinit1", 10, 0, 1);

    LOG_INFO << "should_be_filtered";
    LOG_WARN << "warn_line_1";
    nanolog::set_log_level(nanolog::LogLevel::INFO);
    LOG_INFO << "info_line_2";
    nanolog::flush();

    std::string c1 = read_all(guard1.dir / "reinit1.1.txt");
    TEST_CHECK(count_lines(c1) == 2);
    TEST_CHECK(c1.find("should_be_filtered") == std::string::npos);
    TEST_CHECK(c1.find("warn_line_1") != std::string::npos);
    TEST_CHECK(c1.find("info_line_2") != std::string::npos);

    nanolog::shutdown();
    LOG_CRIT << "after_shutdown_ignored";

    TempDirGuard guard2("nanolog_test_reinit2");
    nanolog::initialize(guard2.dir.string(), "reinit2", 10, 2, 1);
    for (int i = 0; i < 50; ++i) {
        LOG_INFO << "round2_msg" << i;
    }
    nanolog::shutdown();

    std::string c2 = read_all(guard2.dir / "reinit2.1.txt");
    TEST_CHECK(count_lines(c2) == 50);
    TEST_CHECK(c2.find("round2_msg 49") != std::string::npos);
    std::cout << "test_reinit_levels_and_max_files_zero pass!\n";
}

void test_short_lived_threads_no_loss() {
    TempDirGuard guard("nanolog_test_threads");
    nanolog::initialize(guard.dir.string(), "threads", 10, 3, 2);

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

    std::string content = read_all(guard.dir / "threads.1.txt");
    TEST_CHECK(count_lines(content) == static_cast<size_t>(kThreads * kPerThread));
    TEST_CHECK(nanolog::dropped_count() == 0);
    std::cout << "test_short_lived_threads_no_loss pass!\n";
}

void test_roll_real_bytes() {
    TempDirGuard guard("nanolog_test_roll");
    nanolog::initialize(guard.dir.string(), "roll", 1, 3, 4);

    for (int i = 0; i < 15000; ++i) {
        LOG_INFO << "rolling_payload_idx" << i << "extra_text_padding_1234567890";
    }
    nanolog::shutdown();

    auto f1 = guard.dir / "roll.1.txt";
    auto f2 = guard.dir / "roll.2.txt";
    TEST_CHECK(std::filesystem::exists(f1));
    TEST_CHECK(std::filesystem::exists(f2));
    auto sz1 = std::filesystem::file_size(f1);
    TEST_CHECK(sz1 >= 1024ULL * 1024ULL);
    TEST_CHECK(sz1 < 1024ULL * 1024ULL + 1024ULL);
    std::cout << "test_roll_real_bytes pass! roll.1.txt=" << sz1 << " bytes\n";
}

}  // namespace

int main() {
    test_types_and_truncation();
    test_reinit_levels_and_max_files_zero();
    test_short_lived_threads_no_loss();
    test_roll_real_bytes();
    std::cout << "all P0 nanolog tests pass!\n";
}
