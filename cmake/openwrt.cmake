set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_CXX_COMPILER "$ENV{OPENWRT_CXX}")
set(CMAKE_C_COMPILER "$ENV{OPENWRT_CC}")
set(CMAKE_CXX_FLAGS_INIT "-march=armv8-a -Os")
set(CMAKE_FIND_ROOT_PATH "$ENV{TARGET_STAGING}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(Protobuf_PROTOC_EXECUTABLE "$ENV{HOST_PROTOC}" CACHE FILEPATH "Host protoc matching target runtime")
include_directories(SYSTEM "$ENV{TARGET_STAGING}/usr/include")
link_directories("$ENV{TARGET_STAGING}/usr/lib")
# OPENWRT 分支直接链接静态 libwebsockets.a / libprotobuf-lite.a，它们的传递依赖
# （zlib、libm、libatomic、pthread）不会由 find_package 显式引入。standard libraries
# 会被 CMake 放在链接命令的最后，正好满足静态库的"从左到右"解析顺序。
set(OPENWRT_EXTRA_LIBS "-lz -lm -l:libatomic.a -lpthread")
set(CMAKE_C_STANDARD_LIBRARIES "${OPENWRT_EXTRA_LIBS}")
set(CMAKE_CXX_STANDARD_LIBRARIES "${OPENWRT_EXTRA_LIBS}")
