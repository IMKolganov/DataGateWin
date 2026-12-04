#include "TrafficMeter.h"

#include <chrono>
#include <cstdio>
#include <random>
#include <utility>

namespace datagate::session
{
    namespace
    {
        std::string NewGuid()
        {
            std::random_device rd;
            std::uniform_int_distribution<uint32_t> dist;
            const uint32_t a = dist(rd), b = dist(rd), c = dist(rd), d = dist(rd);

            // RFC 4122 version 4.
            char text[37]{};
            std::snprintf(text, sizeof(text), "%08x-%04x-%04x-%04x-%04x%08x",
                          a,
                          b >> 16,
                          (b & 0x0fffu) | 0x4000u,
                          ((c >> 16) & 0x3fffu) | 0x8000u,
                          c & 0xffffu,
                          d);
            return text;
        }
    }

    TrafficMeter::~TrafficMeter()
    {
        Stop();
    }

    void TrafficMeter::Start(Reader reader, Sink sink)
    {
        std::lock_guard<std::mutex> control(_controlMtx);
        if (_thread.joinable())
            return;

        _reader = std::move(reader);
        _sink = std::move(sink);
        _last = TrafficSnapshot{};
        _last.sessionId = NewGuid();
        _hasBase = false;
        _stopping = false;

        // Announce the GUID right away so even a very short session is identified.
        Sample();

        _thread = std::thread([this]()
        {
            std::unique_lock<std::mutex> lock(_waitMtx);
            while (!_wake.wait_for(lock, std::chrono::seconds(1), [this] { return _stopping; }))
            {
                lock.unlock();
                Sample();
                lock.lock();
            }
        });
    }

    void TrafficMeter::Stop()
    {
        std::lock_guard<std::mutex> control(_controlMtx);
        if (!_thread.joinable())
            return;

        {
            std::lock_guard<std::mutex> lock(_waitMtx);
            _stopping = true;
        }
        _wake.notify_all();
        _thread.join();

        _last.final = true;
        Sample();
        _reader = nullptr;
        _sink = nullptr;
    }

    void TrafficMeter::Sample()
    {
        uint64_t in = 0;
        uint64_t out = 0;
        if (_reader && _reader(in, out))
        {
            if (!_hasBase)
            {
                _baseIn = in;
                _baseOut = out;
                _hasBase = true;
            }

            // A tunnel that is going away may read as zero: totals never go backwards.
            if (in >= _baseIn && in - _baseIn > _last.bytesIn)
                _last.bytesIn = in - _baseIn;
            if (out >= _baseOut && out - _baseOut > _last.bytesOut)
                _last.bytesOut = out - _baseOut;
        }

        if (_sink)
            _sink(_last);
    }
}
