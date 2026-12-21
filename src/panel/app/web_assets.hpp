#pragma once
// Static frontend assets embedded into the binary from panel-web/dist.
// Paths always start with '/', e.g. "/index.html", "/assets/index-abc123.js".
// Compressible assets > 512 bytes are gzip-compressed at build time so the
// binary stays small and responses are served zero-copy without runtime cache.
namespace panel::web {

struct WebAsset {
  const char *path;
  const char *content_type;
  const unsigned char *data;
  unsigned long size;
  unsigned long raw_size;
  bool precompressed;
};

extern const WebAsset kAssets[];
extern const int kAssetCount;

} // namespace panel::web
