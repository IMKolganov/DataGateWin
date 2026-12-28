#pragma once

#include "vpn/VpnRunner.h"

#include <functional>
#include <string>

namespace datagate::session
{
    class VpnSessionRunner
    {
    public:
        using LogFn = std::function<void(const std::string& line)>;
        using ConnectedFn = std::function<void(const datagate::vpn::VpnRunner::ConnectedInfo& ci)>;
        using DisconnectedFn = std::function<void(const std::string& reason)>;

        void SetCallbacks(LogFn onLog, ConnectedFn onConnected, DisconnectedFn onDisconnected);

        bool Start(const std::string& config,
                   const std::string& guiVersion,
                   const datagate::vpn::VpnRunner::AuthCreds& creds,
                   std::string& outError);
        void Stop();
        bool TunBytes(uint64_t& bytesIn, uint64_t& bytesOut) const { return _vpn.TunBytes(bytesIn, bytesOut); }

    private:
        datagate::vpn::VpnRunner _vpn;
    };
}
