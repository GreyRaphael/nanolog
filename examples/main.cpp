#include "nanolog.hpp"

int main() {
    nanolog::initialize(
        "log",   // log_directory
        "main",  // log_file_name
        1,       // roll_size_mb
        3,       // max_files_per_day
        10);     // queue_mb

    nanolog::set_thread_name("main");
    for (auto i = 0; i < 4e4; ++i) {
        LOG_INFO << "hello" << i << "world" << 10.1 * i << 'x';
    }
    LOG_WARN << "example finished";

    nanolog::shutdown();
}
