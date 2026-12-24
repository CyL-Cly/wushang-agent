#pragma once
#include "wushang.pb.h"
#include <cstddef>
#include <string>

namespace agent {
// Frames below this size are never worth a compression pass.
inline constexpr size_t compressMinSize = 512;
// A packed frame must save at least this many bytes over the raw encoding.
inline constexpr size_t compressGain = 16;
// An agent never inflates more than its socket read buffer holds.
inline constexpr size_t inflateLimit = 65536;

// Serializes a frame, wrapping it in a CompressedFrame only when compression
// is negotiated and the packed form is actually smaller than the raw one.
std::string encodeFrame(const ws2::Frame &f, bool compress);

// Parses a wire payload. Fails on a nested wrapper, on output beyond limit and
// on a raw_size that disagrees with the inflated length.
bool decodeFrame(const std::string &payload, ws2::Frame &out, size_t limit, bool compress = true);
} // namespace agent
