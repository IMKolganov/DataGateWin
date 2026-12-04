cmake_minimum_required(VERSION 3.22)
project(engine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(ENGINE_SHOW_INCLUDES "Enable MSVC /showIncludes for debugging include duplication" OFF)
option(ENGINE_ENABLE_TAP "Enable TAP-Windows backend (requires tap-windows.h)" OFF)
option(ENGINE_WIN7 "Unsupported Windows 7 engine: Vista/Win7 APIs, no libXray, PE subsystem 6.01" OFF)

if (ENGINE_WIN7)
    set(DATAGATE_WIN32_WINNT 0x0601)
    message(STATUS "ENGINE_WIN7: targeting Windows 7 (_WIN32_WINNT=0x0601), skipping libXray")
else()
    set(DATAGATE_WIN32_WINNT 0x0A00)
endif()

if (MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
    add_compile_options(/FS)
    set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<$<CONFIG:Debug,RelWithDebInfo>:ProgramDatabase>")
endif()

add_executable(engine
        main.cpp
        AppMain.cpp
        AppMain.h
        $<$<PLATFORM_ID:Windows>:engine.rc>

        src/ipc/IpcProtocol.h
        src/ipc/IpcServer.cpp
        src/ipc/IpcServer.h

        src/session/SessionController.cpp
        src/session/SessionController.h
        src/session/SessionState.h

        src/vpn/VpnRunner.cpp
        src/vpn/VpnRunner.h
        src/vpn/client/VpnClient.cpp
        src/vpn/client/VpnClient.h

        src/bridge/client/WssLocalBridge.cpp
        src/bridge/client/WssLocalBridge.h

        src/util/OvpnTransform.cpp
        src/util/OvpnTransform.h
        src/vpn/openvpn_clientapi_fwd.h
        src/util/DatagateJsonLite.cpp
        src/util/DatagateJsonLite.h

        src/vpn/WintunHolder.cpp
        src/vpn/WintunHolder.h
        src/app/CrashReporter.cpp
        src/app/CrashReporter.h
        src/app/ArgParser.cpp
        src/app/ArgParser.h
        src/app/IdleShutdownPolicy.cpp
        src/app/IdleShutdownPolicy.h
        src/app/SessionOrchestrator.cpp
        src/app/SessionOrchestrator.h
        src/app/IpcCommandRouter.cpp
        src/app/IpcCommandRouter.h
        src/app/EngineLifetime.cpp
        src/app/EngineLifetime.h
        src/app/DnsStartupRecovery.cpp
        src/app/DnsStartupRecovery.h
        src/app/EngineShutdownHandler.cpp
        src/app/EngineShutdownHandler.h
        src/session/TrafficMeter.cpp
        src/session/TrafficMeter.h
        src/session/SessionStateStore.cpp
        src/session/SessionStateStore.h
        src/session/OvpnConfigProcessor.cpp
        src/session/OvpnConfigProcessor.h
        src/session/BridgeManager.cpp
        src/session/BridgeManager.h
        src/session/WintunAdapterManager.cpp
        src/session/WintunAdapterManager.h
        src/session/VpnSessionRunner.cpp
        src/session/VpnSessionRunner.h
        src/session/OvpnTextUtils.cpp
        src/session/OvpnTextUtils.h
        src/xray/XrayRuntime.cpp
        src/xray/XrayRuntime.h
        src/xray/XrayConfigBuilder.cpp
        src/xray/XrayConfigBuilder.h
        src/bridge/client/WssBridgeCommon.cpp
        src/bridge/client/WssBridgeCommon.h
        src/bridge/client/TcpWssBridge.cpp
        src/bridge/client/TcpWssBridge.h
        src/bridge/client/UdpWssBridge.cpp
        src/bridge/client/UdpWssBridge.h
        src/bridge/client/WssBridgeOptionsView.cpp
        src/bridge/client/WssBridgeOptionsView.h
)

target_compile_definitions(engine PRIVATE
        _WIN32_WINNT=${DATAGATE_WIN32_WINNT}
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        $<$<BOOL:${ENGINE_WIN7}>:DATAGATE_ENGINE_WIN7=1>
)

target_include_directories(engine PRIVATE
        "${CMAKE_CURRENT_LIST_DIR}"
        "${CMAKE_CURRENT_LIST_DIR}/src"
)

if (MSVC)
    set_target_properties(engine PROPERTIES
            COMPILE_PDB_NAME "engine_compile"
            COMPILE_PDB_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/pdb/engine"
    )
endif()

if (MSVC AND ENGINE_SHOW_INCLUDES)
    target_compile_options(engine PRIVATE /showIncludes)
endif()

find_package(OpenSSL REQUIRED)
find_package(fmt CONFIG REQUIRED)
find_package(jsoncpp CONFIG REQUIRED)
find_package(lz4 CONFIG REQUIRED)
find_package(xxHash CONFIG REQUIRED)
find_package(Boost REQUIRED)
find_package(boost_beast CONFIG REQUIRED)
find_package(asio CONFIG REQUIRED)

set(O3_DIR_RAW "${CMAKE_CURRENT_LIST_DIR}/../openvpn3")
get_filename_component(O3_DIR "${O3_DIR_RAW}" REALPATH)

file(GLOB_RECURSE OPENVPN3_CORE_SOURCES
        "${O3_DIR}/client/*.cpp"
        "${O3_DIR}/openvpn/*.cpp"
)

# Exclude agent
list(FILTER OPENVPN3_CORE_SOURCES EXCLUDE REGEX ".*/openvpn/ovpnagent/.*")

# OMI is useful for option plumbing, but openvpn/omi/openvpn.cpp pulls unix peercred
if (WIN32)
    list(FILTER OPENVPN3_CORE_SOURCES EXCLUDE REGEX ".*/openvpn/omi/openvpn\\.cpp$")
endif()

add_library(ovpn3-core STATIC ${OPENVPN3_CORE_SOURCES})

target_include_directories(ovpn3-core PUBLIC
        "${O3_DIR}"
)

# Patched wintun.hpp must be found before the one in the submodule.
include("${CMAKE_CURRENT_LIST_DIR}/cmake/WintunStatsOverlay.cmake")
set(O3_OVERLAY_DIR "${CMAKE_CURRENT_BINARY_DIR}/openvpn3-overlay")
datagate_generate_wintun_stats_overlay("${O3_DIR}" "${O3_OVERLAY_DIR}")
target_include_directories(ovpn3-core BEFORE PUBLIC "${O3_OVERLAY_DIR}")

if (MSVC)
    set_target_properties(ovpn3-core PROPERTIES
            COMPILE_PDB_NAME "ovpn3_core_compile"
            COMPILE_PDB_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/pdb/ovpn3-core"
    )
endif()

if (MSVC AND ENGINE_SHOW_INCLUDES)
    target_compile_options(ovpn3-core PRIVATE /showIncludes)
endif()

target_compile_definitions(ovpn3-core PUBLIC
        _WIN32_WINNT=${DATAGATE_WIN32_WINNT}
        OPENVPN_VERSION=\"3.11.8_datagate_windows_1.0.25\"
        USE_ASIO
        USE_OPENSSL
        HAVE_LZ4
        NOMINMAX
        WIN32_LEAN_AND_MEAN
)

target_compile_definitions(ovpn3-core PRIVATE
        ASIO_STANDALONE
)

# OpenVPN3 tunutil.hpp always includes tap-windows.h (header only; TAP driver is optional).
set(_vcpkg_inc "")
if (DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
    set(_vcpkg_inc "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/include")
endif()

find_path(TAP_HEADERS_DIR
        NAMES tap-windows.h
        PATHS
        "${_vcpkg_inc}"
        "D:/C++/vcpkg/installed/x64-windows/include"
        "F:/C++/vcpkg/installed/x64-windows/include"
)

if (NOT TAP_HEADERS_DIR)
    message(FATAL_ERROR "tap-windows.h not found (install vcpkg tap-windows6:x64-windows)")
endif()

target_include_directories(ovpn3-core PRIVATE "${TAP_HEADERS_DIR}")
if (ENGINE_ENABLE_TAP)
    target_compile_definitions(ovpn3-core PRIVATE TAP_WIN_COMPONENT_ID=tap0901)
endif()

target_link_libraries(ovpn3-core PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
        fmt::fmt-header-only
        JsonCpp::JsonCpp
        lz4::lz4
        xxHash::xxhash
        asio::asio
)

target_link_libraries(ovpn3-core PRIVATE
        ws2_32
        iphlpapi
        crypt32
        wininet
        setupapi
        cfgmgr32
        rpcrt4
        wtsapi32
        fwpuclnt
)

target_link_libraries(engine PRIVATE
        ovpn3-core
        Dbghelp
        Ws2_32
        Boost::boost
        Boost::beast
)

# Native tests. Not part of the engine build:
#   cmake --build <build dir> --config Release --target wintun_stats_tests
#   ctest --test-dir <build dir> -C Release
enable_testing()
add_executable(wintun_stats_tests EXCLUDE_FROM_ALL tests/WintunStatsTests.cpp)
target_compile_definitions(wintun_stats_tests PRIVATE ASIO_STANDALONE)
target_include_directories(wintun_stats_tests PRIVATE "${TAP_HEADERS_DIR}")
target_link_libraries(wintun_stats_tests PRIVATE ovpn3-core ws2_32 iphlpapi)
add_test(NAME wintun_stats COMMAND wintun_stats_tests)

if (ENGINE_WIN7 AND MSVC)
    target_link_options(engine PRIVATE "/SUBSYSTEM:CONSOLE,6.01")
endif()

# libXray Windows DLL (LoadLibrary at runtime). Fetch via scripts/libxray/fetch-windows.ps1.
# Go-built libXray is not a Windows 7 target — skip it for ENGINE_WIN7.
set(LIBXRAY_DIR "${CMAKE_CURRENT_LIST_DIR}/third_party/libxray")
set(LIBXRAY_DLL "${LIBXRAY_DIR}/libXray.dll")
if (ENGINE_WIN7)
    message(STATUS "ENGINE_WIN7: not shipping libXray.dll (OpenVPN/WSS only)")
elseif (EXISTS "${LIBXRAY_DLL}")
    add_custom_command(TARGET engine POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${LIBXRAY_DLL}"
            "$<TARGET_FILE_DIR:engine>/libXray.dll"
            COMMENT "Copy libXray.dll next to engine.exe"
    )
    message(STATUS "libXray.dll found — will copy next to engine.exe")
else()
    message(WARNING "libXray.dll missing at ${LIBXRAY_DLL}. Run: pwsh -File scripts/libxray/fetch-windows.ps1")
endif()

if (MSVC)
    foreach(_src IN LISTS OPENVPN3_CORE_SOURCES)
        if (_src MATCHES ".*/client/ovpncli\\.cpp$")
            set_source_files_properties("${_src}" PROPERTIES COMPILE_OPTIONS "/bigobj")
        endif()
    endforeach()
endif()
