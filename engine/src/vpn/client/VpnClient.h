// src/vpn/client/VpnClient.h
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace datagate::vpn
{
    class VpnClient
    {
    public:
        struct ConnectedInfo
        {
            int vpnIfIndex = -1;
            std::string vpnIpv4;
            std::string rawInfo;
        };

        struct EvalResult
        {
            bool error = false;
            std::string message;
            std::string profileName;
            std::string friendlyName;
            bool autologin = false;
            std::string windowsDriver;
        };

        struct StatusResult
        {
            bool error = false;
            std::string status;
            std::string message;
        };

        VpnClient();
        ~VpnClient();

        EvalResult Eval(const std::string& ovpnContent, const std::string& guiVersion = "");
        bool ProvideCreds(const std::string& username, const std::string& password, const std::string& response, const std::string& cookie, std::string& outError);
        StatusResult Connect();

        void Stop();
        void WaitDone();

        bool IsConnected() const;
        /// Tunnel octets of the running connection; false when the core cannot be queried.
        bool TunBytes(uint64_t& bytesIn, uint64_t& bytesOut) const;

        std::string LastEventName() const;
        std::string LastEventInfo() const;

        std::function<void(const ConnectedInfo&)> OnConnected;
        std::function<void(const std::string& reason)> OnDisconnected;

        // NEW: core log stream
        std::function<void(const std::string& line)> OnLog;

    private:
        class Impl;
        std::unique_ptr<Impl> _impl;
    };
}
