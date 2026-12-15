cmake_minimum_required(VERSION 3.20.0)
project(nanolog VERSION 2.0.0 LANGUAGES C CXX)

find_package(Threads REQUIRED)

add_library(nanolog INTERFACE)
add_library(nanolog::nanolog ALIAS nanolog)
target_include_directories(nanolog INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:include>
)
target_compile_features(nanolog INTERFACE cxx_std_20)
target_link_libraries(nanolog INTERFACE Threads::Threads)
target_compile_options(nanolog INTERFACE
    "$<$<CXX_COMPILER_ID:MSVC>:/utf-8;/Zc:preprocessor>"
)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(_nanolog_is_top_level ON)
else()
    set(_nanolog_is_top_level OFF)
endif()

option(NANOLOG_BUILD_TESTS "Build nanolog tests and examples" ${_nanolog_is_top_level})

if(NANOLOG_BUILD_TESTS)
    set(CMAKE_CXX_STANDARD 20)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    set(CMAKE_CXX_EXTENSIONS OFF)

    add_executable(main main.cpp)
    target_link_libraries(main PRIVATE nanolog::nanolog)

    add_executable(spsc_test spsc_test.cpp)
    target_link_libraries(spsc_test PRIVATE Threads::Threads)

    add_executable(nanolog_test nanolog_test.cpp nanolog_odr_tu.cpp)
    target_link_libraries(nanolog_test PRIVATE nanolog::nanolog)

    foreach(_tgt main spsc_test nanolog_test)
        target_compile_options(${_tgt} PRIVATE
            "$<$<CXX_COMPILER_ID:MSVC>:/W4;/utf-8>"
            "$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra;-Wpedantic>"
        )
    endforeach()

    enable_testing()
    add_test(NAME spsc_test COMMAND spsc_test)
    add_test(NAME nanolog_test COMMAND nanolog_test)
endif()

include(GNUInstallDirs)
install(FILES nanolog.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(TARGETS nanolog EXPORT nanologTargets)
install(EXPORT nanologTargets
    NAMESPACE nanolog::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nanolog
)
