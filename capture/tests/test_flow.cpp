// Unit tests for the flow tracking code. NETWATCH_NO_MAIN must be defined so
// the capture program's own main() is left out. Build and run:
//   g++ -std=c++20 -fsanitize=address -DNETWATCH_NO_MAIN -o /tmp/test_flow capture/tests/test_flow.cpp -lpcap -lpthread && /tmp/test_flow

// Pull in the standard headers first so the define below only touches our class.
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

// Lets the tests call process_packet() directly with hand built packets.
#define private public
#include "../PacketAnalyzer.cpp"
#undef private

#include <cstdio>

static int failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                    \
        }                                                                  \
    } while (0)

static bool near(double a, double b) { return std::fabs(a - b) < 1e-6; }

// Build an Ethernet + IPv4 + TCP packet. `doff` and `ihl` can be set to lies.
static std::vector<uint8_t> make_tcp(uint8_t ihl, uint8_t doff, std::size_t payload_len,
                                     uint16_t frag_off = 0, uint8_t proto = IPPROTO_TCP) {
    std::vector<uint8_t> b(sizeof(ether_header) + 20 + 20 + payload_len, 0);
    auto* eth = reinterpret_cast<ether_header*>(b.data());
    eth->ether_type = htons(ETHERTYPE_IP);
    auto* ip = reinterpret_cast<iphdr*>(b.data() + sizeof(ether_header));
    ip->version  = 4;
    ip->ihl      = ihl;
    ip->protocol = proto;
    ip->saddr    = htonl(0x0a000001);
    ip->daddr    = htonl(0x0a000002);
    ip->frag_off = htons(frag_off);
    auto* tcp = reinterpret_cast<tcphdr*>(b.data() + sizeof(ether_header) + 20);
    tcp->source = htons(1234);
    tcp->dest   = htons(80);
    tcp->doff   = doff;
    tcp->syn    = 1;
    for (std::size_t i = 0; i < payload_len; ++i) b[sizeof(ether_header) + 40 + i] = uint8_t(i * 7);
    return b;
}

// Feed one packet, capturing only `caplen` bytes into an exactly sized heap
// buffer so the address sanitizer notices any read past the end.
static std::size_t flows_after(const std::vector<uint8_t>& pkt, std::size_t caplen) {
    PacketAnalyzer a{PacketAnalyzer::Config{}};
    std::vector<uint8_t> exact(pkt.begin(), pkt.begin() + caplen);
    pcap_pkthdr hdr{};
    hdr.caplen = static_cast<bpf_u_int32>(caplen);
    hdr.len    = static_cast<bpf_u_int32>(pkt.size());
    a.process_packet(&hdr, exact.data());
    return a.flow_count();
}

static void test_valid_tcp_packet_makes_one_flow() {
    auto pkt = make_tcp(5, 5, 100);
    CHECK(flows_after(pkt, pkt.size()) == 1);
}

static void test_truncated_packets_are_dropped() {
    auto pkt = make_tcp(5, 5, 0);
    // Cut inside the TCP header.
    CHECK(flows_after(pkt, sizeof(ether_header) + 20 + 8) == 0);
    // Cut inside the IP header.
    CHECK(flows_after(pkt, sizeof(ether_header) + 10) == 0);
}

static void test_bad_header_lengths_are_dropped() {
    // TCP data offset says 60 bytes of header but only 20 were captured.
    auto big_doff = make_tcp(5, 15, 0);
    CHECK(flows_after(big_doff, big_doff.size()) == 0);
    // TCP data offset below the 20 byte minimum.
    auto small_doff = make_tcp(5, 2, 20);
    CHECK(flows_after(small_doff, small_doff.size()) == 0);
    // IP header length below the 20 byte minimum.
    auto small_ihl = make_tcp(2, 5, 20);
    CHECK(flows_after(small_ihl, small_ihl.size()) == 0);
    // IP header length that runs past the captured bytes.
    auto big_ihl = make_tcp(15, 5, 0);
    CHECK(flows_after(big_ihl, big_ihl.size()) == 0);
}

static void test_non_first_fragment_is_dropped() {
    auto frag = make_tcp(5, 5, 100, /*frag_off=*/185);
    CHECK(flows_after(frag, frag.size()) == 0);
}

static void test_update_iat_counts_packets_and_gaps() {
    FlowState f;
    const TimePoint t0 = Clock::now();
    f.update_iat(t0);
    CHECK(f.packet_count == 1);
    f.update_iat(t0 + Micros(100));
    f.update_iat(t0 + Micros(300));
    CHECK(f.packet_count == 3);
    // Gaps are 100 and 200 microseconds.
    CHECK(near(f.iat_mean_us, 150.0));
    CHECK(f.last_iat_us == 200);
    // Sample variance of {100, 200} is 5000.
    CHECK(near(f.iat_variance(), 5000.0));
}

static void test_single_packet_has_no_gap_stats() {
    FlowState f;
    f.update_iat(Clock::now());
    CHECK(f.packet_count == 1);
    CHECK(near(f.iat_mean_us, 0.0));
    CHECK(near(f.iat_variance(), 0.0));
}

// Build a packet like make_tcp but with its own source port, so each one is a new flow.
static std::vector<uint8_t> make_flow_pkt(uint16_t src_port) {
    auto b = make_tcp(5, 5, 0);
    auto* tcp = reinterpret_cast<tcphdr*>(b.data() + sizeof(ether_header) + 20);
    tcp->source = htons(src_port);
    return b;
}

static void feed(PacketAnalyzer& a, const std::vector<uint8_t>& pkt) {
    pcap_pkthdr hdr{};
    hdr.caplen = static_cast<bpf_u_int32>(pkt.size());
    hdr.len    = static_cast<bpf_u_int32>(pkt.size());
    a.process_packet(&hdr, pkt.data());
}

static void test_flow_table_stops_growing_at_max_flows() {
    PacketAnalyzer::Config cfg;
    cfg.max_flows = 2;
    PacketAnalyzer a{cfg};
    feed(a, make_flow_pkt(1000));
    feed(a, make_flow_pkt(1001));
    feed(a, make_flow_pkt(1002));  // third flow does not fit
    feed(a, make_flow_pkt(1003));
    CHECK(a.flow_count() == 2);
    CHECK(a.dropped_flow_packets() == 2);
    // A flow that is already tracked keeps counting even when the table is full.
    feed(a, make_flow_pkt(1000));
    CHECK(a.flow_count() == 2);
    CHECK(a.dropped_flow_packets() == 2);
    uint64_t tracked_packets = 0;
    for (const auto& kv : a.flows_) tracked_packets += kv.second.packet_count;
    CHECK(tracked_packets == 3);  // 1000, 1001, then 1000 again
}

int main() {
    test_valid_tcp_packet_makes_one_flow();
    test_truncated_packets_are_dropped();
    test_bad_header_lengths_are_dropped();
    test_non_first_fragment_is_dropped();
    test_update_iat_counts_packets_and_gaps();
    test_single_packet_has_no_gap_stats();
    test_flow_table_stops_growing_at_max_flows();
    if (failures == 0) std::puts("all tests passed");
    return failures == 0 ? 0 : 1;
}
