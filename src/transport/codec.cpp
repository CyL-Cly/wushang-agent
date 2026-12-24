#include "codec.hpp"
#include <zlib.h>

namespace agent {
namespace {
bool deflateRaw(const std::string &raw, std::string &out) {
  uLongf bound = compressBound(uLong(raw.size()));
  out.resize(bound);
  if (compress2(reinterpret_cast<Bytef *>(out.data()), &bound, reinterpret_cast<const Bytef *>(raw.data()),
                uLong(raw.size()), Z_BEST_SPEED) != Z_OK)
    return false;
  out.resize(bound);
  return true;
}

// Streams the output so a highly compressible payload cannot expand past limit
// before the check runs.
bool inflateRaw(const std::string &packed, size_t limit, std::string &out) {
  z_stream zs{};
  if (inflateInit(&zs) != Z_OK)
    return false;
  zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(packed.data()));
  zs.avail_in = uInt(packed.size());
  char chunk[16384];
  out.clear();
  for (;;) {
    zs.next_out = reinterpret_cast<Bytef *>(chunk);
    zs.avail_out = sizeof chunk;
    auto rc = inflate(&zs, Z_NO_FLUSH);
    auto produced = sizeof chunk - zs.avail_out;
    if ((rc != Z_OK && rc != Z_STREAM_END) || out.size() + produced > limit) {
      inflateEnd(&zs);
      return false;
    }
    out.append(chunk, produced);
    if (rc == Z_STREAM_END)
      break;
    if (zs.avail_in == 0 && produced == 0) {
      inflateEnd(&zs);
      return false;
    }
  }
  inflateEnd(&zs);
  return true;
}
} // namespace

std::string encodeFrame(const ws2::Frame &f, bool compress) {
  auto raw = f.SerializeAsString();
  if (!compress || raw.size() < compressMinSize)
    return raw;
  std::string packed;
  if (!deflateRaw(raw, packed) || packed.size() + compressGain >= raw.size())
    return raw;
  ws2::Frame wrapper;
  auto *c = wrapper.mutable_compressed();
  c->set_data(std::move(packed));
  c->set_raw_size(uint32_t(raw.size()));
  return wrapper.SerializeAsString();
}

bool decodeFrame(const std::string &payload, ws2::Frame &out, size_t limit, bool compress) {
  if (!out.ParseFromString(payload))
    return false;
  if (!out.has_compressed())
    return true;
  if (!compress) return false;
  const auto expected = size_t(out.compressed().raw_size());
  if (expected == 0 || expected > limit || out.compressed().data().size() > limit)
    return false;
  std::string raw;
  if (!inflateRaw(out.compressed().data(), limit, raw) || raw.size() != expected)
    return false;
  ws2::Frame inner;
  if (!inner.ParseFromString(raw) || inner.has_compressed())
    return false;
  out = std::move(inner);
  return true;
}
} // namespace agent
