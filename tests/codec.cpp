#include "codec.hpp"
#include <gtest/gtest.h>
#include <random>
#include <zlib.h>
using namespace agent;
using ws2::Frame;
using std::string;
namespace {
string zlibPack(const string &raw) {
  uLongf bound = compressBound(uLong(raw.size()));
  string out(bound, '\0');
  if (compress2(reinterpret_cast<Bytef *>(out.data()), &bound, reinterpret_cast<const Bytef *>(raw.data()),
                uLong(raw.size()), Z_BEST_SPEED) != Z_OK)
    return {};
  out.resize(bound);
  return out;
}
Frame openWrtReport() {
  Frame f;
  auto *report = f.mutable_openwrt_report();
  report->set_boot("boot-0001");
  report->set_seq(42);
  report->set_at(1766000000);
  auto *system = report->mutable_network()->mutable_system();
  system->set_model("MediaTek MT7988A");
  system->set_hostname("router0");
  system->set_firmware("OpenWrt 25.12");
  for (int i = 0; i < 24; ++i) {
    auto *client = report->mutable_network()->add_clients();
    client->set_mac("aa:bb:cc:dd:ee:" + string(2, char('0' + i % 10)));
    client->set_name("device-" + std::to_string(i));
    client->set_ip("192.168.1." + std::to_string(100 + i));
    client->set_kind("wifi");
    client->set_online(i % 3 != 0);
    client->set_radio("radio0");
    client->set_band("5G");
    client->set_ssid("wushang-lan");
    client->set_connection("802.11ax");
    client->set_online_since(1766000000 - i * 60);
    client->set_last_seen(1766000000);
    client->set_first_seen(1765900000);
  }
  return f;
}
Frame randomFrame(size_t size) {
  std::mt19937 gen(20261224);
  std::uniform_int_distribution<int> byte(0, 255);
  string data(size, '\0');
  for (auto &c : data)
    c = char(byte(gen));
  Frame f;
  // High-entropy bytes are the only payload zlib cannot shrink; a string field
  // would have to stay valid UTF-8 and would still compress.
  auto *c = f.mutable_compressed();
  c->set_data(std::move(data));
  c->set_raw_size(uint32_t(size));
  return f;
}
Frame zeroFrame(size_t size) {
  Frame f;
  f.mutable_report()->set_data(string(size, '\0'));
  return f;
}
} // namespace
TEST(Codec, SmallFramesSkipCompression) {
  Frame f;
  f.set_heartbeat(1);
  auto wire = encodeFrame(f, true);
  EXPECT_EQ(wire, f.SerializeAsString());
  Frame out;
  ASSERT_TRUE(decodeFrame(wire, out, inflateLimit));
  EXPECT_EQ(out.heartbeat(), 1u);
}
TEST(Codec, IncompressiblePayloadSkipsCompression) {
  auto f = randomFrame(4096);
  auto wire = encodeFrame(f, true);
  EXPECT_EQ(wire, f.SerializeAsString());
}
TEST(Codec, LargeFrameRoundTrips) {
  auto f = openWrtReport();
  auto raw = f.SerializeAsString();
  ASSERT_GE(raw.size(), compressMinSize);
  auto wire = encodeFrame(f, true);
  EXPECT_LT(wire.size(), raw.size());
  RecordProperty("raw_bytes", std::to_string(raw.size()));
  RecordProperty("wire_bytes", std::to_string(wire.size()));
  RecordProperty("ratio", std::to_string(double(wire.size()) / double(raw.size())));
  Frame out;
  ASSERT_TRUE(decodeFrame(wire, out, inflateLimit));
  EXPECT_EQ(out.SerializeAsString(), raw);
}
TEST(Codec, CompressionIsOptIn) {
  auto f = openWrtReport();
  EXPECT_EQ(encodeFrame(f, false), f.SerializeAsString());
  Frame out;
  EXPECT_FALSE(decodeFrame(encodeFrame(f, true), out, inflateLimit, false));
  EXPECT_TRUE(decodeFrame(encodeFrame(f, false), out, inflateLimit, false));
}
TEST(Codec, RejectsInflateBomb) {
  auto f = zeroFrame(1 << 20);
  auto wire = encodeFrame(f, true);
  EXPECT_LT(wire.size(), size_t(1 << 14));
  Frame out;
  EXPECT_FALSE(decodeFrame(wire, out, inflateLimit));
  Frame wide;
  ASSERT_TRUE(decodeFrame(wire, wide, 2 << 20));
  EXPECT_EQ(wide.SerializeAsString(), f.SerializeAsString());
}
TEST(Codec, RejectsRawSizeMismatch) {
  auto f = openWrtReport();
  Frame wrapper;
  ASSERT_TRUE(wrapper.ParseFromString(encodeFrame(f, true)));
  ASSERT_TRUE(wrapper.has_compressed());
  wrapper.mutable_compressed()->set_raw_size(wrapper.compressed().raw_size() - 1);
  Frame out;
  EXPECT_FALSE(decodeFrame(wrapper.SerializeAsString(), out, inflateLimit));
  wrapper.mutable_compressed()->set_raw_size(0);
  EXPECT_FALSE(decodeFrame(wrapper.SerializeAsString(), out, inflateLimit));
}
TEST(Codec, RejectsNestedCompression) {
  Frame carrier;
  ASSERT_TRUE(carrier.ParseFromString(encodeFrame(openWrtReport(), true)));
  ASSERT_TRUE(carrier.has_compressed());
  // An outer wrapper around a frame that is itself a wrapper.
  auto inner = carrier.SerializeAsString();
  auto packed = zlibPack(inner);
  ASSERT_FALSE(packed.empty());
  Frame nested;
  nested.mutable_compressed()->set_data(packed);
  nested.mutable_compressed()->set_raw_size(uint32_t(inner.size()));
  Frame out;
  EXPECT_FALSE(decodeFrame(nested.SerializeAsString(), out, 2 << 20));
}
TEST(Codec, RejectsGarbage) {
  Frame out;
  EXPECT_FALSE(decodeFrame(string("\xff\xff\xff\xff\xff\xff\xff\xff", 8), out, inflateLimit));
  Frame wrapper;
  wrapper.mutable_compressed()->set_raw_size(1024);
  wrapper.mutable_compressed()->set_data(string("not zlib at all"));
  EXPECT_FALSE(decodeFrame(wrapper.SerializeAsString(), out, inflateLimit));
}
TEST(Codec, LegacyFramesDecodeUnchanged) {
  auto f = openWrtReport();
  Frame out;
  ASSERT_TRUE(decodeFrame(f.SerializeAsString(), out, inflateLimit));
  EXPECT_FALSE(out.has_compressed());
  EXPECT_EQ(out.SerializeAsString(), f.SerializeAsString());
}
