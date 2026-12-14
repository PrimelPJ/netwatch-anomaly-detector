// Unit tests for the flow tracking code. NETWATCH_NO_MAIN must be defined so
// the capture program's own main() is left out. Build and run:
//   g++ -std=c++20 -DNETWATCH_NO_MAIN -o /tmp/test_flow capture/tests/test_flow.cpp -lpcap -lpthread && /tmp/test_flow

#include "../PacketAnalyzer.cpp"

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

int main() {
    test_update_iat_counts_packets_and_gaps();
    test_single_packet_has_no_gap_stats();
    if (failures == 0) std::puts("all tests passed");
    return failures == 0 ? 0 : 1;
}
