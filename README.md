# header-only c++20 cross-platform nanolog

[![CI](https://github.com/GreyRaphael/nanolog/actions/workflows/ci.yml/badge.svg)](https://github.com/GreyRaphael/nanolog/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/GreyRaphael/nanolog)](https://github.com/GreyRaphael/nanolog/releases/latest)

## features

1. header-only, just drop [`nanolog.hpp`](https://github.com/GreyRaphael/nanolog/releases/latest/download/nanolog.hpp) into your project
2. c++20 support: stream style (`LOG_INFO`) & compile-time checked `std::format` style (`LOG_INFO_FMT`), up to 64KB dynamic log lines
3. log levels (`TRACE`/`DEBUG`/`INFO`/`WARN`/`ERROR`/`CRIT`/`OFF`) & compile-time filtering (`NANOLOG_ACTIVE_LEVEL`)
4. restart-safe file rotating (resumes existing files), overflow policy (`DROP` / `BLOCK`), drop warning, real OS TID & custom `set_thread_name()`
5. cross-platform: Linux (GCC/Clang) & Windows (MSVC) tested in CI, plus `nanolog::nanolog` CMake interface target

Based on [NanoLog](https://github.com/Iyengar111/NanoLog) and [nanolog](https://github.com/qicosmos/nanolog)

## quick start

Download the single header from the [latest release](https://github.com/GreyRaphael/nanolog/releases/latest):

```bash
curl -L -o nanolog.hpp https://github.com/GreyRaphael/nanolog/releases/latest/download/nanolog.hpp
```

Or integrate with CMake `FetchContent`:

```cmake
include(FetchContent)
FetchContent_Declare(
    nanolog
    GIT_REPOSITORY https://github.com/GreyRaphael/nanolog.git
    GIT_TAG        v2.0.0
)
FetchContent_MakeAvailable(nanolog)
target_link_libraries(your_app PRIVATE nanolog::nanolog)
```

```cpp
// 可选：在包含 nanolog.hpp 前定义编译期裁剪级别（默认 NANOLOG_LEVEL_TRACE）
// #define NANOLOG_ACTIVE_LEVEL NANOLOG_LEVEL_INFO
#include "nanolog.hpp"

int main() {
    nanolog::set_thread_name("main-worker");
    nanolog::set_log_level(nanolog::LogLevel::DEBUG);
    nanolog::set_overflow_policy(nanolog::OverflowPolicy::BLOCK);  // 默认 DROP
    nanolog::initialize(
        "log",   // log_directory
        "main",  // log_file_name
        1,       // log_file_roll_size_mb
        3,       // max_files
        10);     // queue size in mb
    for (auto i = 0; i < 4e4; ++i) {
        LOG_INFO << "hello" << i << "world" << 10.1 * i << 'x';
        LOG_INFO_FMT("hello {} world {:.2f}", i, 10.1 * i);
    }
    nanolog::flush();
    nanolog::shutdown();
}
```

```bash
log/
	main.1.txt
	main.2.txt
	main.3.txt
```

```bash
# main.1.txt sample
[2026-02-18 17:28:13.614502200][INFO][main-worker][main.cpp:test_file:18] hello 31297 world 316099.7 x 
[2026-02-18 17:28:13.614503400][INFO][main-worker][main.cpp:test_file:18] hello 31298 world 316109.8 x 
[2026-02-18 17:28:13.614504200][INFO][main-worker][main.cpp:test_file:18] hello 31299 world 316119.89999999997 x 
[2026-02-18 17:28:13.614504900][INFO][main-worker][main.cpp:test_file:18] hello 31300 world 316130 x 
[2026-02-18 17:28:13.614505600][INFO][main-worker][main.cpp:test_file:18] hello 31301 world 316140.1 x 
```
