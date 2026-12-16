cmake_minimum_required(VERSION 3.16)
project(tsmerge VERSION 0.1.7 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(tsmerge
    main.cpp
    ts_common.hpp
    ts_fast_io.hpp
    ts_fast_io.cpp
    ts_psi_index.hpp
    ts_psi_index.cpp
    ts_json.hpp
    ts_json.cpp
    ts_matcher.hpp
    ts_matcher.cpp
    ts_pipeline.hpp
    ts_pipeline.cpp
)

target_include_directories(tsmerge PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

if(MSVC)
    target_compile_options(tsmerge PRIVATE /W4 /O2 /utf-8)
    target_compile_definitions(tsmerge PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
else()
    target_compile_options(tsmerge PRIVATE -Wall -Wextra -O3)
endif()
