#pragma once
// Static frontend assets embedded into the binary from panel-web/dist.
// Paths always start with '/', e.g. "/index.html", "/assets/index-abc123.js".
namespace panel::web {

struct WebAsset {
  const char *path;
  const char *content_type;
  const unsigned char *data;
  unsigned long size;
  bool compressible;
};

extern const WebAsset kAssets[];
extern const int kAssetCount;

} // namespace panel::web