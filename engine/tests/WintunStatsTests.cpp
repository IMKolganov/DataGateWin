// Pushes packets through openvpn3's WintunClient over an in-memory ring buffer (no adapter, no admin
// rights) and checks that tunnel traffic is counted. Without the counters the server-pushed
// "inactive <seconds> <bytes>" timer is never re-armed and disconnects a busy session.

#include <openvpn/io/io.hpp>

// Same logging setup as client/ovpncli.cpp; tunsetup.hpp requires it.
#include <client/ovpncli.hpp>
#define OPENVPN_LOG_CLASS openvpn::ClientAPI::LogReceiver
#define OPENVPN_LOG_INFO openvpn::ClientAPI::LogInfo
#include <openvpn/log/logthread.hpp>

#include <openvpn/tun/win/client/tuncli.hpp>

#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>

using namespace openvpn;
using TunWin::WintunClient;

namespace
{
    // Explicit instantiation may name private members, so the test needs no changes to openvpn3.
    template <auto RingMember, auto ReadMember>
    struct PrivateAccess
    {
        friend auto ring_member(WintunClient *) { return RingMember; }
        friend auto read_member(WintunClient *) { return ReadMember; }
    };
    auto ring_member(WintunClient *);
    auto read_member(WintunClient *);
}

template struct PrivateAccess<&WintunClient::ring_buffer, &WintunClient::read>;

namespace
{
    int failures = 0;

    void Check(const char *what, const count_t actual, const count_t expected)
    {
        const bool ok = actual == expected;
        if (!ok)
            ++failures;
        std::cout << (ok ? "PASS " : "FAIL ") << what << ": " << actual << " (expected " << expected << ")\n";
    }

    struct FakeParent : TunClientParent
    {
        int packets = 0;

        // The real parent encrypts the packet in place, so the size must be counted before this call.
        void tun_recv(BufferAllocated &buf) override
        {
            ++packets;
            buf.reset_size();
        }

        void tun_error(const openvpn::Error::Type, const std::string &text) override
        {
            ++failures;
            std::cout << "FAIL tun_error: " << text << "\n";
        }

        void tun_pre_tun_config() override {}
        void tun_pre_route_config() override {}
        void tun_connected() override {}
    };

    // Writes a packet the way the Wintun driver does: 4-byte size, payload, 4-byte alignment.
    void DriverSends(TunWin::TUN_RING *ring, const uint32_t size)
    {
        const ULONG tail = ring->tail.load();
        std::memcpy(&ring->data[tail], &size, sizeof(size));
        std::memset(&ring->data[tail + sizeof(size)], 0x45, size);
        ring->tail.store(tail + ((sizeof(size) + size + 3) & ~3u));
    }
}

int main()
{
    openvpn_io::io_context io;
    FakeParent parent;

    SessionStats::Ptr stats(new SessionStats);
    TunWin::ClientConfig::Ptr config = TunWin::ClientConfig::new_obj();
    config->stats = stats;
    config->frame.reset(new Frame(Frame::Context(512, 2048, 512, 0, sizeof(size_t), 0)));

    RCPtr<WintunClient> client(new WintunClient(io, config.get(), parent));
    TunWin::RingBuffer::Ptr ring(new TunWin::RingBuffer(io));
    client.get()->*ring_member(client.get()) = ring;

    // What cliproto uses to re-arm the inactivity timer.
    count_t reported_in = 0;
    count_t reported_out = 0;
    const auto on_in = stats->set_inc_callback(SessionStats::TUN_BYTES_IN,
                                               [&](const count_t n) { reported_in += n; });
    const auto on_out = stats->set_inc_callback(SessionStats::TUN_BYTES_OUT,
                                                [&](const count_t n) { reported_out += n; });

    // Server -> adapter.
    BufferAllocated packet;
    packet.reset(2048, 0);
    const std::string payload(1001, 'x');
    packet.write(payload.data(), payload.size());
    Check("tun_send accepted", client->tun_send(packet), 1);
    Check("tun_send accepted again", client->tun_send(packet), 1);
    Check("TUN_BYTES_OUT", stats->get_stat(SessionStats::TUN_BYTES_OUT), 2002);
    Check("TUN_PACKETS_OUT", stats->get_stat(SessionStats::TUN_PACKETS_OUT), 2);
    Check("OUT reported to inactivity callback", reported_out, 2002);

    // Adapter -> server.
    DriverSends(ring->send_ring(), 60);
    DriverSends(ring->send_ring(), 1400);
    DriverSends(ring->send_ring(), 7);
    (client.get()->*read_member(client.get()))();
    Check("packets passed to parent", parent.packets, 3);
    Check("TUN_BYTES_IN", stats->get_stat(SessionStats::TUN_BYTES_IN), 1467);
    Check("TUN_PACKETS_IN", stats->get_stat(SessionStats::TUN_PACKETS_IN), 3);
    Check("IN reported to inactivity callback", reported_in, 1467);

    // read() is now waiting for the driver; stop it and drain the cancelled wait.
    client->stop();
    ring->send_tail_moved_asio_event().cancel();
    io.poll();

    std::cout << (failures ? "FAILED" : "OK") << "\n";
    return failures ? 1 : 0;
}
