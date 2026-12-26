# OpenVPN 3 Core never counts tunnel traffic on the Wintun path: openvpn/tun/win/client/wintun.hpp
# does not update SessionStats::TUN_*. The "inactive <seconds> <bytes>" timer is re-armed only by
# those counters, so a server pushing it disconnects the client after <seconds> even under load.
#
# Generate a patched copy of the header in the build directory, to be put on the include path ahead
# of the openvpn3 submodule (which stays untouched).

function(datagate_replace_once content_var anchor replacement)
    set(_content "${${content_var}}")
    string(FIND "${_content}" "${anchor}" _first)
    string(FIND "${_content}" "${anchor}" _last REVERSE)
    if (_first EQUAL -1 OR NOT _first EQUAL _last)
        message(FATAL_ERROR
                "Wintun stats patch: expected exactly one '${anchor}' in wintun.hpp. "
                "openvpn3 changed; review engine/cmake/WintunStatsOverlay.cmake.")
    endif()
    string(REPLACE "${anchor}" "${replacement}" _content "${_content}")
    set(${content_var} "${_content}" PARENT_SCOPE)
endfunction()

function(datagate_generate_wintun_stats_overlay openvpn3_dir overlay_dir)
    set(_relative "openvpn/tun/win/client/wintun.hpp")
    set(_source "${openvpn3_dir}/${_relative}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_source}")

    file(READ "${_source}" _header)
    string(REPLACE "\r\n" "\n" _header "${_header}")

    if (_header MATCHES "TUN_BYTES")
        message(FATAL_ERROR
                "Wintun stats patch: openvpn3 now counts Wintun traffic itself; "
                "remove engine/cmake/WintunStatsOverlay.cmake.")
    endif()

    # Same direction naming as openvpn/tun/tunio.hpp: OUT = written to tun, IN = read from tun.
    set(_anchor "            SetEvent(ring_buffer->receive_ring_tail_moved());\n")
    datagate_replace_once(_header "${_anchor}" "${_anchor}
        if (config->stats)
        {
            config->stats->inc_stat(SessionStats::TUN_BYTES_OUT, buf.size());
            config->stats->inc_stat(SessionStats::TUN_PACKETS_OUT, 1);
        }
")

    # Count before tun_recv(), which encrypts the buffer in place.
    set(_anchor "            parent.tun_recv(buf);\n")
    datagate_replace_once(_header "${_anchor}" "            if (config->stats)
            {
                config->stats->inc_stat(SessionStats::TUN_BYTES_IN, buf.size());
                config->stats->inc_stat(SessionStats::TUN_PACKETS_IN, 1);
            }

${_anchor}")

    # configure_file rewrites the output only when it changes, so reconfiguring does not force a rebuild.
    file(WRITE "${overlay_dir}/wintun.hpp.in" "${_header}")
    configure_file("${overlay_dir}/wintun.hpp.in" "${overlay_dir}/${_relative}" COPYONLY)
endfunction()
