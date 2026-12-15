cmake_minimum_required(VERSION 3.20.0)
project(nanolog VERSION 2.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

add_compile_options(
    "$<$<CXX_COMPILER_ID:MSVC>:/W4;/utf-8;/Zc:preprocessor>"
    "$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra;-Wpedantic>"
)

add_executable(main main.cpp)
target_link_libraries(main PRIVATE Threads::Threads)

add_executable(spsc_test spsc_test.cpp)
target_link_libraries(spsc_test PRIVATE Threads::Threads)

add_executable(nanolog_test nanolog_test.cpp nanolog_odr_tu.cpp)
target_link_libraries(nanolog_test PRIVATE Threads::Threads)

enable_testing()
add_test(NAME spsc_test COMMAND spsc_test)
add_test(NAME nanolog_test COMMAND nanolog_test)
