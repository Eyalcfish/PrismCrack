cmake_minimum_required(VERSION 3.10)
project(ZydisTest)

set(ZYDIS_SRC "C:/Users/fishministrator/zydis")
set(ZYDIS_BUILD "C:/Users/fishministrator/zydis/build")

add_executable(test main.c)

# Headers
target_include_directories(test PRIVATE 
    "${ZYDIS_SRC}/include"
    "${ZYDIS_SRC}/dependencies/zycore/include"
)

# Libraries
target_link_libraries(test
    "${ZYDIS_BUILD}/libZydis.a"
    "${ZYDIS_BUILD}/zycore/libZycore.a"
)