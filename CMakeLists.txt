cmake_minimum_required(VERSION 3.24)
project(wushang_agent VERSION 2.2.5 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
option(OPENWRT "Build for OpenWrt procd" OFF)
option(LINUX_PORTABLE "Link protobuf-lite and libwebsockets archives; use header-only toml++" OFF)
if(LINUX_PORTABLE AND (WIN32 OR OPENWRT))
  message(FATAL_ERROR "LINUX_PORTABLE is for native Linux builds only")
endif()
if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  add_compile_options(/utf-8 /bigobj /permissive- /Zc:__cplusplus)
  add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 UNICODE _UNICODE)
endif()
find_package(Protobuf REQUIRED)
if(WIN32)
  find_package(CURL REQUIRED)
  set(HTTP CURL::libcurl)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(HTTP REQUIRED IMPORTED_TARGET libcurl>=7.85)
  set(HTTP PkgConfig::HTTP)
endif()
find_package(OpenSSL REQUIRED)
include(FetchContent)
FetchContent_Declare(xml_source URL https://codeload.github.com/leethomason/tinyxml2/tar.gz/refs/tags/11.0.0
  URL_HASH SHA256=5556deb5081fb246ee92afae73efd943c889cef0cafea92b0b82422d6a18f289
  SOURCE_SUBDIR no_subproject)
FetchContent_MakeAvailable(xml_source)
add_library(access_deps STATIC ${xml_source_SOURCE_DIR}/tinyxml2.cpp)
target_include_directories(access_deps PUBLIC ${xml_source_SOURCE_DIR})
if(WIN32 OR OPENWRT)
  enable_language(C)
  FetchContent_Declare(sqlite_amalgamation URL https://www.sqlite.org/2025/sqlite-amalgamation-3500400.zip
    URL_HASH SHA256=1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032)
  FetchContent_MakeAvailable(sqlite_amalgamation)
  target_sources(access_deps PRIVATE ${sqlite_amalgamation_SOURCE_DIR}/sqlite3.c)
  target_include_directories(access_deps PUBLIC ${sqlite_amalgamation_SOURCE_DIR})
else()
  find_package(SQLite3 REQUIRED)
  target_link_libraries(access_deps PUBLIC SQLite::SQLite3)
endif()
if(LINUX_PORTABLE OR OPENWRT)
  find_path(TOML_INCLUDE NAMES toml++/toml.hpp toml++/toml.h REQUIRED)
  find_library(PROTOBUF_ARCHIVE NAMES libprotobuf-lite.a REQUIRED)
  add_library(portable_proto INTERFACE)
  target_include_directories(portable_proto INTERFACE ${TOML_INCLUDE} ${Protobuf_INCLUDE_DIRS})
  target_link_libraries(portable_proto INTERFACE ${PROTOBUF_ARCHIVE})
  set(DATA_LIBS portable_proto)
else()
  find_package(tomlplusplus CONFIG REQUIRED)
  set(DATA_LIBS protobuf::libprotobuf-lite tomlplusplus::tomlplusplus)
endif()
if(WIN32)
  find_package(libwebsockets CONFIG REQUIRED)
  set(LWS websockets)
elseif(LINUX_PORTABLE)
  find_package(ZLIB REQUIRED)
  find_path(LWS_INCLUDE libwebsockets.h REQUIRED)
  find_library(LWS_ARCHIVE NAMES libwebsockets.a REQUIRED)
  find_library(CAP_LIBRARY NAMES cap REQUIRED)
  add_library(portable_ws INTERFACE)
  target_include_directories(portable_ws INTERFACE ${LWS_INCLUDE})
  target_link_libraries(portable_ws INTERFACE ${LWS_ARCHIVE} OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB ${CAP_LIBRARY})
  set(LWS portable_ws)
elseif(OPENWRT)
  find_library(LWS NAMES libwebsockets.a REQUIRED)
else()
  pkg_check_modules(LWS REQUIRED IMPORTED_TARGET libwebsockets)
  set(LWS PkgConfig::LWS)
endif()
protobuf_generate_cpp(SOURCES HEADERS protocol/wushang.proto)
add_library(core STATIC ${SOURCES} ${HEADERS} src/core/collector.cpp src/probe/probe.cpp src/app/setup.cpp
  src/app/service.cpp src/transport/socket.cpp)
target_include_directories(core PUBLIC include ${CMAKE_CURRENT_BINARY_DIR})
target_compile_definitions(core PUBLIC WUSHANG_VERSION="${PROJECT_VERSION}")
target_sources(core PRIVATE src/app/update.cpp)
target_link_libraries(core PUBLIC ${DATA_LIBS} ${HTTP} ${LWS})
target_sources(core PRIVATE src/access/ssh.cpp src/access/logs.cpp src/access/lookup.cpp src/access/worker.cpp
  src/openwrt/wol.cpp src/openwrt/tracker.cpp src/openwrt/collector.cpp src/openwrt/sampler.cpp
  third_party/ip2region/base.cc third_party/ip2region/header.cc
  third_party/ip2region/ip.cc third_party/ip2region/search.cc)
target_include_directories(core PRIVATE third_party/ip2region)
target_link_libraries(core PUBLIC access_deps OpenSSL::Crypto)
if(NOT LINUX_PORTABLE)
  target_link_libraries(core PUBLIC OpenSSL::SSL)
endif()
if(WIN32)
  target_sources(core PRIVATE src/platform/windows/system.cpp src/platform/windows/startup.cpp src/platform/windows/qwenwork.cpp)
  target_link_libraries(core PUBLIC wintrust crypt32 version)
  target_link_libraries(core PUBLIC wevtapi advapi32 psapi iphlpapi ws2_32 pdh dxgi gdi32 powrprof ole32 oleaut32 taskschd shell32 uuid)
else()
  target_sources(core PRIVATE src/platform/linux/system.cpp)
  if(OPENWRT)
    target_compile_definitions(core PUBLIC OPENWRT)
    target_sources(core PRIVATE src/platform/openwrt/services.cpp)
    # toolchain 文件里 link_directories() 不会传播到真正的构建目录，而 target_link_directories()
    # 会被 CMake 当成"隐式链接目录"过滤掉（链接命令里不会出现 -L）。这里用 link options 原样
    # 传递 -L，否则下面的 -lubus/-lubox/-lblobmsg_json/-ljson-c 以及 standard libraries 里的 -lz 都找不到。
    # 交叉 ld 在链接 libcurl.so 等共享库时需要按 DT_NEEDED 找到它们的依赖（如 libnghttp2.so.14），
    # 交叉工具链默认搜索路径里没有 SDK 暂存库目录，因此还要 -rpath-link（仅在链接期生效，不写进二进制）。
    # OpenWrt 固件默认不预装 libstdc++，静态链接 libstdc++；libgcc_s 由固件基础包 libgcc1 提供，保持动态链接。
    target_link_options(core INTERFACE "-L$ENV{TARGET_STAGING}/usr/lib" "-Wl,-rpath-link,$ENV{TARGET_STAGING}/usr/lib" "-static-libstdc++")
    target_link_libraries(core PUBLIC ubus ubox blobmsg_json json-c)
  else()
    pkg_check_modules(SYSTEMD IMPORTED_TARGET libsystemd)
    if(SYSTEMD_FOUND)
      target_compile_definitions(core PRIVATE WUSHANG_SYSTEMD)
      target_sources(core PRIVATE src/platform/linux/services.cpp)
      target_link_libraries(core PUBLIC PkgConfig::SYSTEMD)
    else()
      target_sources(core PRIVATE src/platform/linux/no_systemd.cpp)
    endif()
  endif()
endif()
if(NOT WIN32 AND NOT OPENWRT)
  set(PANEL_WEB_DIR ${CMAKE_CURRENT_SOURCE_DIR}/panel-web)
  set(PANEL_WEB_EMBED ${CMAKE_CURRENT_BINARY_DIR}/panel_web_embed.cpp)
  # 前端产物由 panel-web 的 Vite 构建生成（npm ci && npm run build）。
  if(NOT EXISTS ${PANEL_WEB_DIR}/dist/index.html)
    message(FATAL_ERROR "未找到 panel-web/dist/index.html：请先在 panel-web 目录执行 npm ci && npm run build")
  endif()
  file(GLOB_RECURSE PANEL_WEB_DIST_FILES CONFIGURE_DEPENDS "${PANEL_WEB_DIR}/dist/*")
  add_custom_command(
    OUTPUT ${PANEL_WEB_EMBED}
    COMMAND ${CMAKE_COMMAND} -DSRC_DIR=${PANEL_WEB_DIR} -DOUT=${PANEL_WEB_EMBED} -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_web.cmake
    DEPENDS ${PANEL_WEB_DIST_FILES} ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_web.cmake
      ${CMAKE_CURRENT_SOURCE_DIR}/src/panel/app/web_assets.hpp
    COMMENT "Embedding panel web assets")
  set_source_files_properties(${PANEL_WEB_EMBED} PROPERTIES COMPILE_OPTIONS "-O0")
  target_sources(core PRIVATE
    src/panel/json.hpp src/panel/util.cpp src/panel/store.cpp src/panel/http.cpp src/panel/api_common.cpp
    src/panel/monitor.cpp src/panel/api_core.cpp src/panel/api_sites.cpp src/panel/api_files.cpp
    src/panel/sites/web.cpp src/panel/sites/model.cpp src/panel/sites/proxy.cpp src/panel/sites/baota.cpp
    src/panel/sites/settings.cpp src/panel/sites/render.cpp src/panel/sites/waf.cpp
    src/panel/api_software.cpp src/panel/api_webserver.cpp src/panel/api_docker.cpp src/panel/api_security.cpp src/panel/api_terminal.cpp
    src/panel/api_dns.cpp
    src/panel/webserver/manager.cpp
    src/panel/dns/provider.cpp src/panel/dns/credentials.cpp src/panel/dns/sync.cpp src/panel/dns/catalog.cpp
    src/panel/dns/records.cpp src/panel/dns/automation.cpp src/panel/api_dns_auto.cpp
    src/panel/ssl/cert.cpp src/panel/ssl/issue.cpp
    src/panel/core/crypto.cpp src/panel/core/migrations.cpp src/panel/core/audit.cpp src/panel/core/selfcert.cpp
    src/panel/auth/auth.cpp src/panel/tasks/tasks.cpp
    src/panel/app/bootstrap.cpp src/panel/app/cli.cpp src/panel/app/panel_main.cpp
    ${PANEL_WEB_EMBED})
  target_include_directories(core PRIVATE src/panel src/panel/core src/panel/auth src/panel/app src/panel/tasks
    src/panel/dns src/panel/ssl)
  # Single switch for the panel entry point so OpenWrt and Windows builds can
  # never reference it by accident.
  target_compile_definitions(core PUBLIC WUSHANG_PANEL)
  # Argon2id password hashing. Prefer the static archive so the binary keeps a
  # single runtime dependency footprint on minimal servers.
  find_path(ARGON2_INCLUDE NAMES argon2.h)
  find_library(ARGON2_LIBRARY NAMES argon2)
  find_file(ARGON2_ARCHIVE NAMES libargon2.a
    PATHS /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE} /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib)
  if(NOT ARGON2_INCLUDE OR (NOT ARGON2_LIBRARY AND NOT ARGON2_ARCHIVE))
    message(FATAL_ERROR "libargon2 development files are required for the panel (apt install libargon2-dev)")
  endif()
  target_include_directories(core PRIVATE ${ARGON2_INCLUDE})
  if(ARGON2_ARCHIVE)
    target_link_libraries(core PUBLIC ${ARGON2_ARCHIVE})
  else()
    target_link_libraries(core PUBLIC ${ARGON2_LIBRARY})
  endif()
  find_library(PANEL_UTIL_LIBRARY NAMES util)
  if(PANEL_UTIL_LIBRARY)
    target_link_libraries(core PUBLIC ${PANEL_UTIL_LIBRARY})
  endif()
  # 嵌入前端的静态资源支持按请求协商 gzip 压缩。
  find_package(ZLIB REQUIRED)
  target_link_libraries(core PUBLIC ZLIB::ZLIB)
endif()
add_executable(wushang-agent src/app/main.cpp)
target_link_libraries(wushang-agent PRIVATE core)
include(CTest)
if(BUILD_TESTING)
 find_package(GTest REQUIRED)
 add_executable(unit tests/core.cpp tests/access.cpp tests/ssh.cpp tests/update.cpp tests/openwrt.cpp tests/wol.cpp)
 if(WIN32)
   target_sources(unit PRIVATE tests/qwenwork.cpp)
 endif()
 if(NOT WIN32 AND NOT OPENWRT)
   target_sources(unit PRIVATE tests/panel.cpp)
   target_include_directories(unit PRIVATE src/panel src/panel/core src/panel/auth src/panel/app src/panel/tasks)
 endif()
 target_link_libraries(unit PRIVATE core GTest::gtest_main)
 add_test(NAME unit COMMAND unit)
endif()
install(TARGETS wushang-agent RUNTIME DESTINATION .)
install(FILES packaging/config.example.toml README.md DESTINATION .)

install(FILES LICENSE NOTICE DESTINATION .)
if(WIN32)
  install(FILES packaging/install.ps1 packaging/update.ps1 DESTINATION .)
else()
  install(PROGRAMS packaging/install.sh packaging/update.sh DESTINATION .)
  if(OPENWRT)
    install(FILES packaging/wushang-agent.init packaging/wushang-update.init DESTINATION .)
  else()
    install(FILES packaging/wushang-agent.service packaging/wushang-panel.service packaging/wushang-update.service packaging/wushang-update.timer DESTINATION .)
  endif()
endif()
