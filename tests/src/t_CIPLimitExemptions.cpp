#include <doctest/doctest.h>
#include "../../src/network/CIPLimitExemptions.h"

TEST_CASE("ClientIPExempt matches only configured IPv4 peers")
{
    CIPLimitExemptions peers;
    CHECK_FALSE(peers.contains(0x7f000001));
    REQUIRE(peers.load("127.0.0.1, 192.0.2.10 - 192.0.2.20, 198.51.100.0/24, 203.0.113.5/32"));
    CHECK(peers.contains(0x7f000001));
    CHECK_FALSE(peers.contains(0x0100007f));
    CHECK_FALSE(peers.contains(0xc0000209));
    CHECK(peers.contains(0xc000020a));
    CHECK(peers.contains(0xc000020f));
    CHECK(peers.contains(0xc0000214));
    CHECK_FALSE(peers.contains(0xc0000215));
    CHECK(peers.contains(0xc6336400));
    CHECK(peers.contains(0xc63364ff));
    CHECK_FALSE(peers.contains(0xc6336500));
    CHECK(peers.contains(0xcb007105));
    CHECK_FALSE(peers.contains(0xcb007106));
    REQUIRE(peers.load("  "));
    CHECK_FALSE(peers.contains(0x7f000001));
}

TEST_CASE("ClientIPExempt rejects the entire list on a malformed rule")
{
    CIPLimitExemptions peers;
    for (auto bad : {"127.0.0.1,", "127.0.0.1,,10.0.0.1", "127.0.0.1,10.0.0.256",
                     "10.0.0.4-10.0.0.1", "10.0.0.0/33", "10.0.0.1/24", "0.0.0.0/0",
                     "0.0.0.0-255.255.255.255", "127.1", "01.2.3.4", "*", "::1", "host"})
    {
        CAPTURE(bad);
        REQUIRE(peers.load("127.0.0.1"));
        CHECK_FALSE(peers.load(bad));
        CHECK_FALSE(peers.contains(0x7f000001));
        CHECK_FALSE(peers.contains(0x0a000001));
        CHECK(std::string_view(peers.text()).empty());
    }
}
