# 更新日志 (Changelog)

## [v2.1.0] - 2026-12-15

### 新增特性
- **按日期切分日志文件**：输出文件名变为 `<name>.YYYY-MM-DD.<index>.txt`，跨 0 点自动切换到新日期的 `.1.txt`，历史日期文件不会被覆盖；`initialize()` 的 `max_files` 参数更名为 `max_files_per_day`，仅限制**当天**的最大文件数并循环复用。
- **进程重启续写**：启动时扫描当天已有日志文件，未满则追加续写，已满则顺延到下一编号，不再覆盖历史日志。
- **编译期日志级别裁剪**：支持 `DEBUG` / `INFO` / `WARN` / `ERR` 四级日志（`LOG_DEBUG` / `LOG_INFO` / `LOG_WARN` / `LOG_ERR` 及对应 `*_FMT` 宏），可通过 `NANOLOG_ACTIVE_LEVEL`（含 `NANOLOG_LEVEL_OFF`）在编译期彻底剔除低级别日志。
- **队列溢出策略**：新增 `OverflowPolicy::DROP`（默认）/ `OverflowPolicy::BLOCK` 与 `set_overflow_policy()`；丢日志时在日志文件内追加 `[WARN][nanolog] dropped N log messages (total: M)` 告警。
- **64KB 超长日志**：单条日志在 512B 栈上缓冲基础上支持动态扩容，最高 64KB，超出部分以 `...` 截断。
- **真实线程 ID 与线程命名**：日志默认输出操作系统真实线程 ID（Linux 为 kernel TID），并新增 `nanolog::set_thread_name()` 自定义线程名。
- **CMake 集成**：提供 `nanolog::nanolog` `INTERFACE` target，支持 `FetchContent` / `add_subdirectory` / `install`。

### 兼容性改进
- **兼容 GCC 11.4 / 12**：去除对 C++20 `<chrono>` 时区库的依赖；缺少标准库 `<format>` 时自动降级（`NANOLOG_HAS_STD_FORMAT == 0`），仅禁用 `LOG_*_FMT`，流式接口与其余功能完全可用。最低要求 **GCC 11.4+ / Clang 15+ / MSVC 2022+**。
- CI 新增「GCC 无 `std::format`」矩阵项，持续保障降级路径可用。

### 工程整理
- 删除遗留的 `spsc.hpp` / `spsc_test.cpp`，项目重组为 `include/` + `examples/` + `tests/` 目录结构；README 补充 `OverflowPolicy`、按日期滚动说明与多个 Quick Start 示例。

### 不兼容变更（从 v2.0.0 升级请注意）
- 日志文件名新增日期段：`<name>.<index>.txt` → `<name>.YYYY-MM-DD.<index>.txt`。
- 日志级别精简为四级：移除 `LOG_CRIT` / `LOG_CRIT_FMT`，请改用 `LOG_ERR` / `LOG_ERR_FMT`；错误级别在日志中显示为 `[ERR]`。
- `initialize()` 的 `max_files` 更名为 `max_files_per_day`（位置参数调用不受影响，语义变为按天限制）。

---

## [v2.0.0] - 2026-12-15

### 新增特性
- **编译期格式化接口**：新增 `LOG_INFO_FMT` / `LOG_WARN_FMT` / `LOG_CRIT_FMT` 宏，基于 C++20 `std::format_string` 实现编译期格式串与参数类型校验；静态格式串不拷贝入队列，配合 `reserve/commit` 实现前端零拷贝写入。
- **生命周期与可观测接口**：新增 `nanolog::flush()`、`nanolog::shutdown()` 与 `nanolog::dropped_count()`，并在 `nanolog.hpp` 顶部提供 `NANOLOG_VERSION_*` 版本宏。
- **更丰富的日志类型支持**：流式 `<<` 完整支持 `bool`、全宽标准整型（兼容 Linux LP64 / Windows LLP64）、`long double`、`const void*`、`std::nullptr_t`、`std::string_view`、`std::string` 及空指针安全输出，超长字符串按长度前缀截断并追加 `"..."`。
- **工程与 CI 完善**：引入多编译器测试套件（GCC / Clang / MSVC + ASan + UBSan + TSan）与自动化 Release 工作流，每次发版自动附带独立单头文件 `nanolog.hpp`。

### 性能优化
- **前端日志头压缩**：引入编译期文件名提取 `extract_file_name` 与调用点静态元数据 `LogSite`，每条日志头部压缩至 16 字节（`ts_ns` + `site*`），线程 ID 移至队列初始化时缓存。
- **SPSC 环形队列优化**：移除未使用的 `p_shared.write_idx` 死原子写；构造时仅初始化首个哨兵块实现物理内存按需分页，消除线程首次写日志的缺页毛刺与冗余 RSS 占用；消费端支持批量 `commit_read()`。
- **后端格式化与 I/O 重构**：新增秒级时间戳缓存 `TimestampCache` 避免每条查表与堆分配；整型、浮点型与指针通过 `std::to_chars` 零分配写入 `64KB` 复用批缓冲，使用 `std::FILE*` 批量落盘。
- **稳态无锁轮询与多队列归并**：后台线程维护私有队列列表与 `m_has_pending` 标志，稳态 `poll()` 零锁零 `shared_ptr` 原子计数；多生产线程并发时按 `ts_ns` 归并有序落盘。

### 并发安全与缺陷修复
- **修复 ODR 违规**：将内部队列与工具类从头文件匿名命名空间迁至 `nanolog::detail`，收拢全局状态，支持多编译单元安全包含与链接。
- **修复类型编码越界**：`get_type_id()` 新增编译期 `static_assert` 校验，消除未知算术类型静默回退导致解码崩坏的问题；`MsgHeader::size` 扩展至 `uint32_t` 消除 16 位长度溢出。
- **修复 Lost Wakeup 与退出丢日志**：使用 `exchange(false, acq_rel)` 消除 Store-Load 唤醒丢失竞态；线程退出仅标记 `detached` 并由消费者确认队列排空后回收，彻底杜绝短生命周期线程及主线程退出时的尾部日志丢失与 UAF；支持二次 `initialize()` 重新绑定已有线程。
- **修复文件滚动与边界保护**：按真实输出文本字节数统计滚动大小，`roll_mb == 0` / `max_files == 0` 均钳位为至少 `1`；文件打开失败时及时清理批缓冲避免内存无限增长；宏改用 `LogVoidify::operator&` 规避运算符优先级误解析。

### 兼容性与破坏性变更
- 要求编译期启用 **C++20**（GCC 13+ / Clang 17+ / MSVC 19.34+，需支持 `<format>`、`std::chrono::zoned_time` 与 `<charconv>`）。
- 流式与格式化接口均保留在 `nanolog.hpp` 单头文件内，`LOG_INFO` / `LOG_WARN` / `LOG_CRIT` 与 `nanolog::initialize()` 原有调用方式保持兼容。

---

## [v1.5.0] - 2026-02-18
- 使用 C++20 `std::atomic::wait` / `notify_one` 优化唤醒机制，解决 MSVC 15ms 唤醒延迟问题。

## [v1.4.0] - 2026-02-17
- 将每线程 SPSC 队列迁移至堆上分配，支持动态容量配置。

## [v1.3.0] - 2026-02-17
- 合并为单头文件 `nanolog.hpp` 形态，集成变长 SPSC 队列。

## [v1.2.0] - 2026-02-16
- 引入基于栈上缓冲与定长结构体的优化版本。

## [v1.0.0] ~ [v1.1.0]
- 初始版本与基础流式 `<<` 日志实现。
