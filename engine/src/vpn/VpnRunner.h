// src/vpn/VpnRunner.h
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace datagate::vpn
{
    class VpnClient;

    class VpnRunner
    {
    public:
        struct ConnectedInfo
        {
            int vpnIfIndex = -1;
            std::string vpnIpv4;
        };

        VpnRunner();
        ~VpnRunner();

        struct AuthCreds
        {
            std::string username;
            std::string password;
            std::string response;
            std::string cookie;
            bool present = false;
        };

        bool Start(const std::string& ovpnContentUtf8, const std::string& guiVersion, std::string& outError);
        bool Start(const std::string& ovpnContentUtf8, const std::string& guiVersion, const AuthCreds& creds, std::string& outError);
        void Stop();

        bool IsConnected() const;
        bool TunBytes(uint64_t& bytesIn, uint64_t& bytesOut) const;
        std::string LastEventName() const;
        std::string LastEventInfo() const;

        std::function<void(const ConnectedInfo&)> OnConnected;
        std::function<void(const std::string& reason)> OnDisconnected;

        std::function<void(const std::string& line)> OnLog;

    private:
        void ResetClientLocked();

        mutable std::mutex _mtx{};
        std::unique_ptr<VpnClient> _client;
    };
}
