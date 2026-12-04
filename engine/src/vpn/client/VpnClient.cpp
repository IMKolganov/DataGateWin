// src/vpn/client/VpnClient.cpp
#include "VpnClient.h"

#include "app/CrashReporter.h"

// IMPORTANT: the only translation unit that includes OpenVPN Client API header.
#include <client/ovpncli.hpp>

#include <atomic>
#include <condition_variable>
#include <cctype>
#include <exception>
#include <mutex>
#include <sstream>
#include <string>
#include <utility>

namespace datagate::vpn
{
    static bool HasWindowsDriverWintun(const std::string& ovpn)
    {
        std::istringstream iss(ovpn);
        std::string line;

        while (std::getline(iss, line))
        {
            auto i = line.find_first_not_of(" \t\r\n");
            if (i == std::string::npos)
                continue;

            const char c = line[i];
            if (c == '#' || c == ';')
                continue;

            // Match: windows-driver <value>
            static constexpr const char* kKey = "windows-driver";
            static constexpr size_t kKeyLen = 14;

            if (line.size() < i + kKeyLen)
                continue;

            if (line.compare(i, kKeyLen, kKey) != 0)
                continue;

            auto j = line.find_first_not_of(" \t", i + kKeyLen);
            if (j == std::string::npos)
                return false;

            auto k = line.find_first_of(" \t\r\n", j);
            std::string val = (k == std::string::npos) ? line.substr(j) : line.substr(j, k - j);

            for (auto& ch : val)
                ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));

            return val == "wintun";
        }

        return false;
    }

    class VpnClient::Impl : public openvpn::ClientAPI::OpenVPNClient
    {
    public:
        explicit Impl(VpnClient& owner)
            : _owner(owner)
        {
        }

        bool pause_on_connection_timeout() override { return false; }

        void event(const openvpn::ClientAPI::Event& ev) override
        {
            {
                std::lock_guard<std::mutex> lock(_mtx);
                _lastEventName = ev.name;
                _lastEventInfo = ev.info;
            }

            if (ev.name == "CONNECTED")
            {
                _dynamicChallengeInfo.clear();
                _connected = true;

                ConnectedInfo ci{};
                try
                {
                    const auto info = connection_info();
                    ci.vpnIfIndex = -1;
                    ci.vpnIpv4 = info.vpnIp4;
                    ci.rawInfo = info.serverHost + ":" + info.serverPort + " proto=" + info.serverProto;
                }
                catch (const std::exception& ex)
                {
                    CrashReporter::ReportNonFatal("VpnClient.connection_info", ex.what());
                }
                catch (...)
                {
                    CrashReporter::ReportNonFatal("VpnClient.connection_info", "Unknown exception");
                }

                if (_owner.OnConnected)
                    _owner.OnConnected(ci);
            }
            else
            {
                if (ev.name == "DYNAMIC_CHALLENGE")
                {
                    _dynamicChallengeInfo = ev.info;
                    if (_owner.OnLog)
                        _owner.OnLog("[vpn][auth] DYNAMIC_CHALLENGE");
                    return;
                }

                if (ev.name == "AUTH_FAILED")
                {
                    if (_owner.OnLog)
                        _owner.OnLog(std::string("[vpn][auth] AUTH_FAILED") + (ev.info.empty() ? "" : (" " + ev.info)));
                }

                if (ev.name == "DISCONNECTED" || ev.name == "EXITING" || ev.name == "AUTH_FAILED" || ev.fatal)
                {
                    _connected = false;

                    std::string reason;
                    if (!_dynamicChallengeInfo.empty())
                        reason = std::string("DYNAMIC_CHALLENGE ") + _dynamicChallengeInfo;
                    else if (ev.info.empty())
                        reason = ev.name;
                    else
                        reason = ev.info;

                    if (_owner.OnDisconnected)
                        _owner.OnDisconnected(reason);

                    SignalDone();
                }
            }
        }

        void acc_event(const openvpn::ClientAPI::AppCustomControlMessageEvent&) override
        {
            // Not used now
        }

        void log(const openvpn::ClientAPI::LogInfo& logInfo) override
        {
            if (!_owner.OnLog)
                return;

            _owner.OnLog(logInfo.text);
        }

        void external_pki_cert_request(openvpn::ClientAPI::ExternalPKICertRequest&) override {}
        void external_pki_sign_request(openvpn::ClientAPI::ExternalPKISignRequest&) override {}

        VpnClient::EvalResult Eval(const std::string& ovpnContent, const std::string& guiVersion)
        {
            openvpn::ClientAPI::Config cfg;
            cfg.content = ovpnContent;
            cfg.guiVersion = guiVersion;

            // IMPORTANT: cfg.wintun must be set BEFORE eval_config(),
            // because eval_config() copies config into state->clientconf.
            cfg.wintun = HasWindowsDriverWintun(cfg.content);

            const auto ev = openvpn::ClientAPI::OpenVPNClient::eval_config(cfg);

            if (_owner.OnLog)
            {
                _owner.OnLog(std::string("[vpn][eval] cfg.wintun=") + (cfg.wintun ? "1" : "0"));
                _owner.OnLog(std::string("[vpn][eval] error=") + (ev.error ? "1" : "0") + " msg=" + ev.message);
                _owner.OnLog(std::string("[vpn][eval] windowsDriver=") + (ev.windowsDriver.empty() ? "<empty>" : ev.windowsDriver));
                _owner.OnLog(std::string("[vpn][eval] profileName=") + ev.profileName + " friendlyName=" + ev.friendlyName);
                _owner.OnLog(std::string("[vpn][eval] autologin=") + (ev.autologin ? "1" : "0")
                    + " staticChallengeLen=" + std::to_string(ev.staticChallenge.size()));
            }

            VpnClient::EvalResult r;
            r.error = ev.error;
            r.message = ev.message;
            r.profileName = ev.profileName;
            r.friendlyName = ev.friendlyName;
            r.autologin = ev.autologin;
            r.windowsDriver = ev.windowsDriver;
            return r;
        }

        bool ProvideCreds(const std::string& username, const std::string& password, const std::string& response, const std::string& cookie, std::string& outError)
        {
            openvpn::ClientAPI::ProvideCreds creds;
            creds.username = username;
            creds.password = password;
            creds.response = response;
            creds.dynamicChallengeCookie = cookie;

            const auto st = provide_creds(creds);
            if (_owner.OnLog)
            {
                _owner.OnLog(std::string("[vpn][creds] error=") + (st.error ? "1" : "0")
                    + " status=" + st.status + " msg=" + st.message
                    + " userLen=" + std::to_string(username.size())
                    + " responseLen=" + std::to_string(response.size())
                    + " cookieLen=" + std::to_string(cookie.size()));
            }

            if (st.error)
            {
                outError = st.message.empty() ? std::string("provide_creds failed") : st.message;
                return false;
            }

            return true;
        }

        VpnClient::        StatusResult Connect()
        {
            VpnClient::StatusResult r;

            _done = false;
            _connected = false;
            _dynamicChallengeInfo.clear();

            try
            {
                const auto st = openvpn::ClientAPI::OpenVPNClient::connect();
                r.error = st.error;
                r.status = st.status;
                r.message = st.message;
            }
            catch (const std::exception& ex)
            {
                CrashReporter::ReportNonFatal("VpnClient.connect", ex.what());
                r.error = true;
                r.message = std::string("connect() threw: ") + ex.what();
            }
            catch (...)
            {
                CrashReporter::ReportNonFatal("VpnClient.connect", "Unknown exception");
                r.error = true;
                r.message = "connect() threw: unknown exception";
            }

            _connected = false;
            SignalDone();
            return r;
        }

        void Stop()
        {
            try
            {
                openvpn::ClientAPI::OpenVPNClient::stop();
            }
            catch (const std::exception& ex)
            {
                CrashReporter::ReportNonFatal("VpnClient.stop", ex.what());
            }
            catch (...)
            {
                CrashReporter::ReportNonFatal("VpnClient.stop", "Unknown exception");
            }
        }

        void WaitDone()
        {
            std::unique_lock<std::mutex> lock(_mtx);
            _cv.wait(lock, [&] { return _done.load(); });
        }

        bool IsConnected() const
        {
            return _connected.load();
        }

        std::string LastEventName() const
        {
            std::lock_guard<std::mutex> lock(_mtx);
            return _lastEventName;
        }

        std::string LastEventInfo() const
        {
            std::lock_guard<std::mutex> lock(_mtx);
            return _lastEventInfo;
        }

    private:
        void SignalDone()
        {
            {
                std::lock_guard<std::mutex> lock(_mtx);
                _done = true;
            }
            _cv.notify_all();
        }

    private:
        VpnClient& _owner;

        mutable std::mutex _mtx{};
        std::condition_variable _cv{};
        std::atomic<bool> _done{false};
        std::atomic<bool> _connected{false};

        std::string _lastEventName{};
        std::string _lastEventInfo{};
        std::string _dynamicChallengeInfo{};
    };

    bool VpnClient::TunBytes(uint64_t& bytesIn, uint64_t& bytesOut) const
    {
        if (!_impl || !_impl->IsConnected())
            return false;

        const auto stats = _impl->tun_stats();
        if (stats.bytesIn < 0 || stats.bytesOut < 0)
            return false;

        bytesIn = static_cast<uint64_t>(stats.bytesIn);
        bytesOut = static_cast<uint64_t>(stats.bytesOut);
        return true;
    }

    VpnClient::VpnClient()
        : _impl(std::make_unique<Impl>(*this))
    {
    }

    VpnClient::~VpnClient() = default;

    VpnClient::EvalResult VpnClient::Eval(const std::string& ovpnContent, const std::string& guiVersion)
    {
        return _impl->Eval(ovpnContent, guiVersion);
    }

    VpnClient::StatusResult VpnClient::Connect()
    {
        return _impl->Connect();
    }

    bool VpnClient::ProvideCreds(const std::string& username, const std::string& password, const std::string& response, const std::string& cookie, std::string& outError)
    {
        return _impl->ProvideCreds(username, password, response, cookie, outError);
    }

    void VpnClient::Stop()
    {
        _impl->Stop();
    }

    void VpnClient::WaitDone()
    {
        _impl->WaitDone();
    }

    bool VpnClient::IsConnected() const
    {
        return _impl->IsConnected();
    }

    std::string VpnClient::LastEventName() const
    {
        return _impl->LastEventName();
    }

    std::string VpnClient::LastEventInfo() const
    {
        return _impl->LastEventInfo();
    }
}
