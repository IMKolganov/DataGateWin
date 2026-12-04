// src/vpn/VpnRunner.cpp
#include "VpnRunner.h"

#include "app/CrashReporter.h"
#include "vpn/client/VpnClient.h"

#include <exception>

namespace datagate::vpn
{
    VpnRunner::VpnRunner() = default;

    VpnRunner::~VpnRunner()
    {
        Stop();
    }

    void VpnRunner::ResetClientLocked()
    {
        _client.reset();
    }

    bool VpnRunner::Start(const std::string& ovpnContentUtf8, const std::string& guiVersion, std::string& outError)
    {
        AuthCreds empty{};
        return Start(ovpnContentUtf8, guiVersion, empty, outError);
    }

    bool VpnRunner::Start(const std::string& ovpnContentUtf8, const std::string& guiVersion, const AuthCreds& creds, std::string& outError)
    {
        std::unique_ptr<VpnClient> client = std::make_unique<VpnClient>();

        client->OnConnected = [this](const VpnClient::ConnectedInfo& ci)
        {
            std::function<void(const ConnectedInfo&)> cb;
            {
                std::lock_guard<std::mutex> lock(_mtx);
                cb = OnConnected;
            }

            if (!cb)
                return;

            ConnectedInfo x{};
            x.vpnIfIndex = ci.vpnIfIndex;
            x.vpnIpv4 = ci.vpnIpv4;
            cb(x);
        };

        client->OnDisconnected = [this](const std::string& reason)
        {
            std::function<void(const std::string&)> cb;
            {
                std::lock_guard<std::mutex> lock(_mtx);
                cb = OnDisconnected;
            }

            if (cb)
                cb(reason);
        };

        // NEW: forward log lines from core
        client->OnLog = [this](const std::string& line)
        {
            std::function<void(const std::string&)> cb;
            {
                std::lock_guard<std::mutex> lock(_mtx);
                cb = OnLog;
            }
            if (cb)
                cb(line);
        };

        {
            std::lock_guard<std::mutex> lock(_mtx);
            if (_client)
            {
                outError = "VPN already started";
                return false;
            }
            _client = std::move(client);
        }

        VpnClient* c = nullptr;
        {
            std::lock_guard<std::mutex> lock(_mtx);
            c = _client.get();
        }

        // helpful stage logs
        if (OnLog)
            OnLog("[vpn] Eval()...");

        auto eval = c->Eval(ovpnContentUtf8, guiVersion);
        if (eval.error)
        {
            outError = "Eval failed: " + eval.message;
            std::lock_guard<std::mutex> lock(_mtx);
            ResetClientLocked();
            return false;
        }

        if (OnLog)
            OnLog("[vpn] Connect()...");

        // autologin=1 (cert-only): no creds unless this is a CRV1 retry.
        // autologin=0: username/password / static-challenge from ProvideCreds.
        if (!eval.autologin)
        {
            if (!creds.present)
            {
                outError = "openvpn_auth_required";
                std::lock_guard<std::mutex> lock(_mtx);
                ResetClientLocked();
                return false;
            }

            if (OnLog)
                OnLog("[vpn] ProvideCreds()...");

            std::string credErr;
            if (!c->ProvideCreds(creds.username, creds.password, creds.response, creds.cookie, credErr))
            {
                outError = credErr.empty() ? std::string("openvpn_auth_required") : credErr;
                std::lock_guard<std::mutex> lock(_mtx);
                ResetClientLocked();
                return false;
            }
        }
        else if (creds.present)
        {
            if (OnLog)
                OnLog("[vpn] ProvideCreds() (dynamic challenge)...");

            std::string credErr;
            if (!c->ProvideCreds(creds.username, creds.password, creds.response, creds.cookie, credErr))
            {
                outError = credErr.empty() ? std::string("openvpn_auth_required") : credErr;
                std::lock_guard<std::mutex> lock(_mtx);
                ResetClientLocked();
                return false;
            }
        }

        auto status = c->Connect();
        if (status.error)
        {
            outError = "Connect failed: " + status.message;
            std::lock_guard<std::mutex> lock(_mtx);
            ResetClientLocked();
            return false;
        }

        return true;
    }

    void VpnRunner::Stop()
    {
        std::unique_ptr<VpnClient> local;

        {
            std::lock_guard<std::mutex> lock(_mtx);
            local = std::move(_client);
        }

        if (!local)
            return;

        try { local->Stop(); } catch (const std::exception& ex) { CrashReporter::ReportNonFatal("VpnRunner.stop", ex.what()); } catch (...) { CrashReporter::ReportNonFatal("VpnRunner.stop", "Unknown exception"); }
        try { local->WaitDone(); } catch (const std::exception& ex) { CrashReporter::ReportNonFatal("VpnRunner.wait_done", ex.what()); } catch (...) { CrashReporter::ReportNonFatal("VpnRunner.wait_done", "Unknown exception"); }
    }

    bool VpnRunner::IsConnected() const
    {
        std::lock_guard<std::mutex> lock(_mtx);
        return _client ? _client->IsConnected() : false;
    }

    bool VpnRunner::TunBytes(uint64_t& bytesIn, uint64_t& bytesOut) const
    {
        std::lock_guard<std::mutex> lock(_mtx);
        return _client && _client->TunBytes(bytesIn, bytesOut);
    }

    std::string VpnRunner::LastEventName() const
    {
        std::lock_guard<std::mutex> lock(_mtx);
        return _client ? _client->LastEventName() : std::string();
    }

    std::string VpnRunner::LastEventInfo() const
    {
        std::lock_guard<std::mutex> lock(_mtx);
        return _client ? _client->LastEventInfo() : std::string();
    }
}
