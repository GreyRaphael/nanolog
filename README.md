# header-only c++20 cross-platform nanolog

[![CI](https://github.com/GreyRaphael/nanolog/actions/workflows/ci.yml/badge.svg)](https://github.com/GreyRaphael/nanolog/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/GreyRaphael/nanolog)](https://github.com/GreyRaphael/nanolog/releases/latest)

## features

1. **单头文件即插即用**：仅需将 [`nanolog.hpp`](https://github.com/GreyRaphael/nanolog/releases/latest/download/nanolog.hpp) 放入工程即可使用（零第三方依赖）
2. **双风格 C++20 API**：流式接口（`LOG_DEBUG` / `LOG_INFO` / `LOG_WARN` / `LOG_ERR`）与编译期格式校验接口（`LOG_*_FMT`，基于 `std::format_string`），支持最高 64KB 动态扩容超长日志
3. **4 级精简日志 + 编译期零开销裁剪**：支持 `DEBUG` / `INFO` / `WARN` / `ERR` 四级日志，以及通过 `NANOLOG_ACTIVE_LEVEL`（含 `NANOLOG_LEVEL_OFF`）在编译期彻底剔除低级别日志
4. **按日期切分 + 重启续写**：输出格式为 `<name>.YYYY-MM-DD.<index>.txt`，通过 `max_files_per_day` 限制**单日**最大文件数并循环覆盖，跨 0 点自动切新文件且重启不覆盖已有日志
5. **溢出控制与线程标识**：支持 `OverflowPolicy::DROP` / `OverflowPolicy::BLOCK` 两种背压策略、丢日志计数与日志内 `[WARN][nanolog] dropped ...` 告警、真实 OS TID 与自定义 `set_thread_name()`
6. **跨平台与编译器兼容性**：支持 **GCC 11.4+ / Clang 15+ / MSVC 2022+**（C++20）与 CMake `nanolog::nanolog`；在带 `<format>` 的环境（GCC 13+ / Clang 17+ / MSVC 2022+）自动启用 `LOG_*_FMT`，在 GCC 11.4 / 12 等无 `<format>` 环境下自动平滑降级（`NANOLOG_HAS_STD_FORMAT == 0`），保留全部流式日志与其余特性

Based on [NanoLog](https://github.com/Iyengar111/NanoLog) and [nanolog](https://github.com/qicosmos/nanolog)

---

## 安装与集成

### 方式一：直接下载单头文件

```bash
curl -L -o nanolog.hpp https://github.com/GreyRaphael/nanolog/releases/latest/download/nanolog.hpp
```

编译时启用 C++20 并链接线程库（Linux 示例）：

```bash
g++ -std=c++20 -O2 -pthread your_app.cpp -o your_app
```

> **编译器要求**：最低支持 **GCC 11.4+ / Clang 15+ / MSVC 2022+**（需启用 C++20）。
> - 当标准库提供完整 `<format>`（`__cpp_lib_format >= 202106L`，如 GCC 13+ / Clang 17+ / MSVC 2022+）时，自动定义 `NANOLOG_HAS_STD_FORMAT = 1` 并启用 `LOG_*_FMT` 宏。
> - 在 GCC 11.4 / 12 等缺少 `<format>` 或 `<chrono>` 时区库的环境下，头文件自动降级为 `NANOLOG_HAS_STD_FORMAT = 0`（也可手动定义 `-DNANOLOG_HAS_STD_FORMAT=0`），`LOG_DEBUG` / `LOG_INFO` / `LOG_WARN` / `LOG_ERR` 流式接口、按日期滚动、线程命名与溢出策略等全部功能均正常可用。

### 方式二：CMake `FetchContent`

```cmake
include(FetchContent)
FetchContent_Declare(
    nanolog
    GIT_REPOSITORY https://github.com/GreyRaphael/nanolog.git
    GIT_TAG        v2.1.0
)
FetchContent_MakeAvailable(nanolog)
target_link_libraries(your_app PRIVATE nanolog::nanolog)
```

---

## Quick Start（最小文件日志示例）

```cpp
#include "nanolog.hpp"

int main() {
    nanolog::initialize(
        "log",   // log_directory: 日志输出目录
        "main",  // log_file_name: 日志文件名前缀
        1,       // roll_size_mb: 单个文件滚动阈值 (MB)
        3,       // max_files_per_day: 当天最多保留/轮转的日志文件数
        10);     // queue_mb: 每个业务线程的 SPSC 队列大小 (MB，默认 16)

    nanolog::set_log_level(nanolog::LogLevel::DEBUG);  // 运行期默认级别为 INFO

    LOG_DEBUG << "debug msg, seq=" << 1;
    LOG_INFO << "server started on port" << 8080;
    LOG_WARN_FMT("high latency: {:.2f} ms", 12.345);
    LOG_ERR_FMT("request failed, code={}", -1);

    nanolog::flush();     // 可选：同步等待后台线程落盘并 fflush
    nanolog::shutdown();  // 优雅退出（若不手动调用，进程退出时 LifetimeGuard 也会自动清理）
}
```

生成的目录结构（按本地日期切分，当天超 `roll_size_mb` 顺延编号，跨 0 点自动重开新日期文件）：

```text
log/
├── main.2026-12-15.1.txt
├── main.2026-12-15.2.txt
├── main.2026-12-15.3.txt
└── main.2026-12-16.1.txt
```

日志内容示例（不设自定义线程名时默认输出系统真实线程 ID，Linux 为 kernel TID）：

```text
[2026-12-15 18:05:58.123456789][DEBUG][14521][main.cpp:main:13] debug msg, seq= 1 
[2026-12-15 18:05:58.123457210][INFO][14521][main.cpp:main:14] server started on port 8080 
[2026-12-15 18:05:58.123457890][WARN][14521][main.cpp:main:15] high latency: 12.35 ms
[2026-12-15 18:05:58.123458320][ERR][14521][main.cpp:main:16] request failed, code=-1
```

---

## 常用 Examples

### Example 1：4 个日志级别与流式 / `std::format` 写法对比

`nanolog` 提供 `DEBUG` / `INFO` / `WARN` / `ERR` 四个核心级别，并同时支持流式（`<<`）和 `std::format` 风格（编译期校验格式串与参数类型）：

```cpp
#include "nanolog.hpp"
#include <string>

int main() {
    nanolog::initialize("log", "api_demo", 16, 5);
    nanolog::set_log_level(nanolog::LogLevel::DEBUG);

    std::string user = "alice";
    double latency_ms = 3.14159;

    // 1) 流式接口：适合快速拼接字段（各参数间自动以空格分隔）
    LOG_DEBUG << "recv packet len=" << 128;
    LOG_INFO  << "user login:" << user;
    LOG_WARN  << "slow query latency=" << latency_ms;
    LOG_ERR   << "db connection lost, retry=" << 3;

    // 2) FMT 接口：支持精确格式化，前端零拷贝编码、后台线程统一格式化
    LOG_DEBUG_FMT("recv packet len={}", 128);
    LOG_INFO_FMT("user login: {}", user);
    LOG_WARN_FMT("slow query latency={:.2f}ms", latency_ms);
    LOG_ERR_FMT("db connection lost, retry={}", 3);

    nanolog::shutdown();
}
```

> **提示**：使用 `LOG_*_FMT` 时若格式串与参数不匹配（如 `LOG_INFO_FMT("x={:d}", "abc")`），将在**编译期直接报错**。

### Example 2：控制台输出模式（CLI / 调试工具）

```cpp
#include "nanolog.hpp"

int main() {
    // 仅传入 queue_mb（默认 16），将日志直接输出到 stdout，不会在磁盘创建文件
    nanolog::initialize(8);
    nanolog::set_log_level(nanolog::LogLevel::DEBUG);

    LOG_DEBUG_FMT("cli mode initialized");
    LOG_INFO << "hello stdout" << 42;
    LOG_ERR_FMT("sample error exit code={}", 1);

    nanolog::shutdown();
}
```

### Example 3：运行期动态调级与编译期零开销裁剪

1. **运行期动态调整级别**（线程安全，无需重启进程）：

```cpp
#include "nanolog.hpp"

int main() {
    nanolog::initialize("log", "level_demo", 16, 4);

    LOG_DEBUG << "skipped under default INFO level";  // 默认级别是 INFO，本行不记录
    LOG_INFO << "normal info";

    nanolog::set_log_level(nanolog::LogLevel::DEBUG);
    LOG_DEBUG << "now DEBUG is visible";

    nanolog::set_log_level(nanolog::LogLevel::WARN);
    LOG_INFO << "filtered out";
    LOG_WARN << "still visible";

    nanolog::shutdown();
}
```

2. **编译期零开销裁剪**（必须在 `#include "nanolog.hpp"` **之前**定义 `NANOLOG_ACTIVE_LEVEL`，或通过编译器 `-DNANOLOG_ACTIVE_LEVEL=...` 传入）：

```cpp
// 可选级别宏：
//   NANOLOG_LEVEL_DEBUG (0, 默认)
//   NANOLOG_LEVEL_INFO  (1)
//   NANOLOG_LEVEL_WARN  (2)
//   NANOLOG_LEVEL_ERR   (3)
//   NANOLOG_LEVEL_OFF   (4, 彻底关闭所有日志宏)
#define NANOLOG_ACTIVE_LEVEL NANOLOG_LEVEL_WARN
#include "nanolog.hpp"

int expensive_debug_calc();

int main() {
    nanolog::initialize("log", "trimmed", 16, 4);

    // 低于 WARN 的宏在编译期直接展开为空操作，参数表达式 even 函数调用均不会被求值：
    LOG_DEBUG << expensive_debug_calc();
    LOG_INFO_FMT("won't evaluate: {}", expensive_debug_calc());

    LOG_WARN << "warn still active";
    LOG_ERR_FMT("err still active");

    nanolog::shutdown();
}
```

### Example 4：多线程日志与自定义线程名

每个业务线程拥有独立的 SPSC 无锁队列，无锁并发写入，后台消费线程按时间戳归并有序写盘：

```cpp
#include "nanolog.hpp"
#include <thread>
#include <vector>

int main() {
    nanolog::initialize("log", "mt_demo", 32, 4, 8);
    nanolog::set_thread_name("main-accept");
    LOG_INFO << "spawning workers";

    std::vector<std::thread> workers;
    for (int i = 0; i < 4; ++i) {
        workers.emplace_back([i] {
            nanolog::set_thread_name("worker-" + std::to_string(i));
            for (int seq = 0; seq < 1000; ++seq) {
                LOG_INFO_FMT("task {} finished", seq);
            }
            // 如需恢复为默认真实 OS TID，传入空字符串即可：
            nanolog::set_thread_name("");
        });
    }
    for (auto &t : workers) t.join();

    nanolog::shutdown();
}
```

### Example 5：队列溢出策略选择、丢日志统计与手动刷盘

```cpp
#include "nanolog.hpp"
#include <iostream>

int main() {
    // 若追求绝对不因瞬时突发流量丢日志，可在 initialize 前或运行期切换为 BLOCK
    nanolog::set_overflow_policy(nanolog::OverflowPolicy::BLOCK);
    nanolog::initialize("log", "reliable", 64, 5, 16);

    for (int i = 0; i < 100000; ++i) {
        LOG_INFO_FMT("audit event id={}", i);
    }

    // 关键阶段后等待异步日志落盘
    nanolog::flush();

    std::cout << "dropped logs: " << nanolog::dropped_count() << '\n';
    nanolog::shutdown();
}
```

---

## 核心机制说明

### `OverflowPolicy`（`DROP` vs `BLOCK`）详解

`nanolog` 采用 **每线程独立 SPSC 无锁环形队列（容量由 `queue_mb` 指定） + 单后台异步写盘线程** 架构。
**只有当单个业务线程写入速度长期或瞬间超过后台磁盘线程消费速度，导致该线程的 SPSC 队列被彻底写满时，`OverflowPolicy` 才会介入。**

| 策略 | 行为说明 | 优点与代价 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **`OverflowPolicy::DROP`**（**默认**） | 队列满时不等待，立即放弃该条日志；累加全局 `dropped_count()`，并在后台下一轮处理时向日志文件追加一行告警：<br>`[WARN][nanolog] dropped N log messages (total: M)` | 业务线程零阻塞、P99 延迟恒定不受慢磁盘抖动影响；极端突发时会丢部分日志，但**不会静默丢失**（文件内可见丢弃告警） | **低延迟核心链路**、高频交易/音视频/游戏/实时服务，保护主业务延迟优先于日志全量留存 |
| **`OverflowPolicy::BLOCK`** | 队列满时主动通知后台消费并通过 `std::this_thread::yield()` 让出 CPU 等待队列腾出空闲槽位，直到写入成功 | 正常情况下因队列满造成的丢失率为 **0** | **离线批处理、审计日志、压测校准工具**或严格要求业务宁可放慢也不能丢日志的场景 |

**常见误解澄清：**
1. **`DROP` 不是“平时就会随机丢日志”**：只要磁盘跟得上（或通过增大 `queue_mb` 吸收突发峰值），`DROP` 同样零丢失；只有在队列真满的极端情况才触发。
2. **`BLOCK` 不会导致系统死锁**：若单条日志大小本身超过队列可容纳上限（例如 `queue_mb = 0` 或极端配置导致 `max_payload_size()` 小于消息体），即便在 `BLOCK` 模式下仍会立即兜底丢弃并计数，防止生产者永久卡死；若在阻塞期间调用了 `shutdown()` 或通过 `set_overflow_policy(DROP)` 切回丢弃模式，阻塞线程也会立刻安全退出等待。
3. **支持运行期动态切换**：可通过 `nanolog::set_overflow_policy(...)` 随时切换（例如服务正常期用 `DROP`，导出对账任务前临时切到 `BLOCK`），并通过 `nanolog::overflow_policy()` 查询当前策略。

---

### 按日期切分与 `max_files_per_day` 说明

- **文件命名格式**：`<log_dir>/<log_name>.YYYY-MM-DD.<index>.txt`（使用当前系统本地时区日期）。
- **当天内滚动与 `max_files_per_day` 语义**：
  - 日志优先写入当前日期的 `.1.txt`。
  - 当单文件真实写入字节达到 `roll_size_mb`（最小钳位为 `1MB`）时，自动滚动到 `.2.txt`、`.3.txt`，直到 `max_files_per_day`（最小钳位为 `1`）。
  - 如果**同一天**日志继续写满第 `max_files_per_day` 个文件，将循环回到当天的 `.1.txt` 覆盖复用，确保**单日磁盘占用有严格上界**（上限约 `roll_size_mb * max_files_per_day`）。
- **跨 0 点自动切日（不覆盖历史日期）**：
  - 后台写入线程检测到日志时间戳跨入新的一天时，会 flush 并关闭昨日文件，自动切换到新日期的 `.1.txt`。
  - 前几天的历史文件不会被覆盖或自动删除，方便按日期归档、检索与 `cron`/脚本清理过期天数日志。
- **重启续写**：
  - 进程在同一天内重启时，会自动扫描当天已有的 `.<YYYY-MM-DD>.1.txt` ~ `.<max_files_per_day>.txt`，选择最新写入的文件：未满则追加续写，已满则顺延到下一编号（不丢失重启前已落盘日志）。

---

## 项目结构与本地测试

```text
nanolog/
├── include/nanolog.hpp      # 唯一的库文件（single header-only）
├── examples/main.cpp        # 最小使用示例
├── tests/                   # 单元/并发/基准测试
│   ├── nanolog_test.cpp
│   └── nanolog_odr_tu.cpp   # 多翻译单元 ODR 校验
├── CMakeLists.txt           # 提供 nanolog::nanolog INTERFACE target
├── CHANGELOG.md
└── README.md
```

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build -C Release --output-on-failure

# 可选 CMake 开关（作为子项目引入时默认均为 OFF）
#   -DNANOLOG_BUILD_TESTS=ON      构建 tests/
#   -DNANOLOG_BUILD_EXAMPLES=ON   构建 examples/
```
