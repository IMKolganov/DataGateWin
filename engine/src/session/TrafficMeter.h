#pragma once

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace datagate::session
{
    struct TrafficSnapshot
    {
        std::string sessionId; // GUID of this session
        uint64_t bytesIn = 0;  // received from the tunnel since connect
        uint64_t bytesOut = 0; // sent into the tunnel since connect
        bool final = false;    // last report for this session
    };

    /// Gives every established session a GUID and reports its tunnel traffic once a second.
    class TrafficMeter
    {
    public:
        /// Returns cumulative counters; false when they cannot be read right now.
        using Reader = std::function<bool(uint64_t& bytesIn, uint64_t& bytesOut)>;
        using Sink = std::function<void(const TrafficSnapshot&)>;

        ~TrafficMeter();

        /// No-op while already running, so a reconnect inside one session keeps its GUID.
        void Start(Reader reader, Sink sink);

        /// Reads one last time and reports the final totals. Call while the tunnel is still up.
        void Stop();

    private:
        void Sample();

        std::mutex _controlMtx; // serializes Start/Stop
        std::mutex _waitMtx;
        std::condition_variable _wake;
        bool _stopping = false;
        std::thread _thread;

        // Touched by the worker thread only while it runs, by Start/Stop only while it does not.
        Reader _reader;
        Sink _sink;
        TrafficSnapshot _last;
        uint64_t _baseIn = 0;
        uint64_t _baseOut = 0;
        bool _hasBase = false;
    };
}
