cmake_minimum_required(VERSION 3.20.0)
project(nanolog VERSION 2.0.0 LANGUAGES CXX)

find_package(Threads REQUIRED)
include(GNUInstallDirs)

add_library(nanolog INTERFACE)
add_library(nanolog::nanolog ALIAS nanolog)
target_include_directories(nanolog INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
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

option(NANOLOG_BUILD_TESTS "Build nanolog tests" ${_nanolog_is_top_level})
option(NANOLOG_BUILD_EXAMPLES "Build nanolog examples" ${_nanolog_is_top_level})

function(nanolog_enable_warnings target)
    target_compile_options(${target} PRIVATE
        "$<$<CXX_COMPILER_ID:MSVC>:/W4>"
        "$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra;-Wpedantic>"
    )
endfunction()

if(NANOLOG_BUILD_EXAMPLES)
    add_executable(nanolog_example examples/main.cpp)
    target_link_libraries(nanolog_example PRIVATE nanolog::nanolog)
    nanolog_enable_warnings(nanolog_example)
endif()

if(NANOLOG_BUILD_TESTS)
    enable_testing()
    add_executable(nanolog_test tests/nanolog_test.cpp tests/nanolog_odr_tu.cpp)
    target_link_libraries(nanolog_test PRIVATE nanolog::nanolog)
    nanolog_enable_warnings(nanolog_test)
    add_test(NAME nanolog_test COMMAND nanolog_test)
endif()

install(FILES include/nanolog.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(TARGETS nanolog EXPORT nanologTargets)
install(EXPORT nanologTargets
    NAMESPACE nanolog::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nanolog
)
