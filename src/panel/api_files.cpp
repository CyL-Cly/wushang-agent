#include "api.hpp"
#include "audit.hpp"
#include "auth.hpp"
#include "safe_archive.hpp"
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <map>
#include <mutex>
#include <pwd.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <unordered_map>

namespace fs = std::filesystem;

namespace panel {
namespace {

std::mutex g_idCacheMu;
std::unordered_map<uid_t, std::string> g_uidNameCache;
std::unordered_map<gid_t, std::string> g_gidNameCache;
int64_t g_idCacheAt = 0;

std::string lookupUidName(uid_t uid) {
  int64_t now = util::nowSec();
  {
    std::lock_guard lk(g_idCacheMu);
    if (now - g_idCacheAt > 300 || g_uidNameCache.size() > 1024) {
      g_uidNameCache.clear();
      g_gidNameCache.clear();
      g_idCacheAt = now;
    }
    auto it = g_uidNameCache.find(uid);
    if (it != g_uidNameCache.end()) return it->second;
  }
  struct passwd pwd{}, *res = nullptr;
  char buf[4096];
  std::string name = (getpwuid_r(uid, &pwd, buf, sizeof buf, &res) == 0 && res && res->pw_name)
                         ? std::string(res->pw_name)
                         : std::to_string(uid);
  std::lock_guard lk(g_idCacheMu);
  g_uidNameCache.emplace(uid, name);
  return name;
}

std::string lookupGidName(gid_t gid) {
  int64_t now = util::nowSec();
  {
    std::lock_guard lk(g_idCacheMu);
    if (now - g_idCacheAt > 300 || g_gidNameCache.size() > 1024) {
      g_uidNameCache.clear();
      g_gidNameCache.clear();
      g_idCacheAt = now;
    }
    auto it = g_gidNameCache.find(gid);
    if (it != g_gidNameCache.end()) return it->second;
  }
  struct group grp{}, *res = nullptr;
  char buf[4096];
  std::string name = (getgrgid_r(gid, &grp, buf, sizeof buf, &res) == 0 && res && res->gr_name)
                         ? std::string(res->gr_name)
                         : std::to_string(gid);
  std::lock_guard lk(g_idCacheMu);
  g_gidNameCache.emplace(gid, name);
  return name;
}

bool moveFileAtomicStream(const std::string &src, const std::string &dest, int mode, int64_t &sizeOut) {
  struct stat st{};
  if (::stat(src.c_str(), &st) != 0) return false;
  sizeOut = int64_t(st.st_size);
  int fd = ::open(src.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ::fsync(fd);
    ::close(fd);
  }
  ::chmod(src.c_str(), mode_t(mode));
  if (::rename(src.c_str(), dest.c_str()) == 0) return true;
  if (errno != EXDEV) return false;
  std::string tmp = dest + ".tmp." + util::randomHex(4);
  int inFd = ::open(src.c_str(), O_RDONLY | O_CLOEXEC);
  if (inFd < 0) return false;
  int outFd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode_t(mode));
  if (outFd < 0) {
    ::close(inFd);
    return false;
  }
  char buf[65536];
  ssize_t n;
  bool ok = true;
  while ((n = ::read(inFd, buf, sizeof buf)) > 0) {
    ssize_t off = 0;
    while (off < n) {
      ssize_t w = ::write(outFd, buf + off, size_t(n - off));
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) {
        ok = false;
        break;
      }
      off += w;
    }
    if (!ok) break;
  }
  if (n < 0) ok = false;
  if (ok) ::fsync(outFd);
  ::close(inFd);
  ::close(outFd);
  if (!ok) {
    ::unlink(tmp.c_str());
    return false;
  }
  ::chmod(tmp.c_str(), mode_t(mode));
  if (::rename(tmp.c_str(), dest.c_str()) != 0) {
    ::unlink(tmp.c_str());
    return false;
  }
  ::unlink(src.c_str());
  return true;
}

std::string cleanPath(const std::string &in) {
  std::string p = util::trim(in);
  check(!p.empty(), "路径不能为空");
  check(p[0] == '/', "路径必须是绝对路径");
  check(p.find('\0') == std::string::npos, "路径无效");
  std::vector<std::string> parts;
  for (auto &seg : util::split(p, '/')) {
    if (seg.empty() || seg == ".") continue;
    if (seg == "..") fail("路径不允许包含 ..");
    parts.push_back(seg);
  }
  return "/" + util::join(parts, "/");
}

// lstat-based existence: a dangling symlink is still an entry to delete/move,
// and a stat failure other than ENOENT/ENOTDIR (e.g. EACCES) must never be
// mistaken for "path does not exist".
int entryStatErr(const std::string &path) {
  struct stat st{};
  if (::lstat(path.c_str(), &st) == 0) return 0;
  return errno;
}

std::string permString(mode_t m) {
  std::string s(10, '-');
  if (S_ISDIR(m)) s[0] = 'd';
  else if (S_ISLNK(m)) s[0] = 'l';
  const char *rwx = "rwxrwxrwx";
  for (int i = 0; i < 9; ++i)
    if (m & (1 << (8 - i))) s[size_t(i + 1)] = rwx[i];
  return s;
}

Json entryJson(const std::string &path, const std::string &name, const struct stat &st) {
  Json j = Json::object();
  j["name"] = name;
  j["path"] = path;
  j["is_dir"] = S_ISDIR(st.st_mode);
  j["is_link"] = S_ISLNK(st.st_mode);
  j["size"] = S_ISDIR(st.st_mode) ? 0 : int64_t(st.st_size);
  j["mode"] = int64_t(st.st_mode & 07777);
  j["perm"] = permString(st.st_mode);
  j["mtime"] = int64_t(st.st_mtime);
  j["owner"] = lookupUidName(st.st_uid);
  j["group"] = lookupGidName(st.st_gid);
  j["uid"] = int64_t(st.st_uid);
  j["gid"] = int64_t(st.st_gid);
  return j;
}

Response filesList(Request &req) {
  std::string path = cleanPath(req.queryParam("path", kWebRoot));
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) fail("目录不存在");
  check(S_ISDIR(st.st_mode), "不是目录");
  Json entries = Json::array();
  std::error_code ec;
  for (auto &e : fs::directory_iterator(path, fs::directory_options::skip_permission_denied, ec)) {
    struct stat est{};
    if (::lstat(e.path().c_str(), &est) != 0) continue;
    entries.push(entryJson(e.path().string(), e.path().filename().string(), est));
  }
  auto &items = entries.arr();
  std::sort(items.begin(), items.end(), [](const Json &a, const Json &b) {
    bool ad = a.at("is_dir").asBool(), bd = b.at("is_dir").asBool();
    if (ad != bd) return ad;
    return a.at("name").str() < b.at("name").str();
  });
  Json data = Json::object();
  data["path"] = path;
  data["parent"] = path == "/" ? "/" : fs::path(path).parent_path().string();
  data["entries"] = entries;
  data["usage"] = Json::object();
  struct statvfs vfs{};
  if (statvfs(path.c_str(), &vfs) == 0) {
    Json u = Json::object();
    u["total"] = int64_t(vfs.f_blocks) * int64_t(vfs.f_frsize);
    u["avail"] = int64_t(vfs.f_bavail) * int64_t(vfs.f_frsize);
    u["free"] = int64_t(vfs.f_bfree) * int64_t(vfs.f_frsize);
    data["usage"] = u;
  }
  return Response::ok(data);
}

Response filesRead(Request &req) {
  std::string path = cleanPath(req.queryParam("path"));
  struct stat st{};
  check(::stat(path.c_str(), &st) == 0, "文件不存在", 404);
  check(S_ISREG(st.st_mode), "不是普通文件");
  check(st.st_size <= (4 << 20), "文件超过 4MB，无法在线编辑，请下载后查看");
  std::string content;
  check(util::readFile(path, content, 4 << 20), "无法读取文件");
  if (content.find('\0') != std::string::npos) fail("二进制文件不支持在线编辑");
  Json data = Json::object();
  data["path"] = path;
  data["content"] = content;
  data["size"] = int64_t(st.st_size);
  data["perm"] = permString(st.st_mode);
  return Response::ok(data);
}

Response filesWrite(Request &req) {
  auto body = req.json();
  std::string path = cleanPath(body.at("path").str());
  std::string content = body.at("content").str();
  int mode = 0644;
  struct stat st{};
  if (::stat(path.c_str(), &st) == 0) mode = int(st.st_mode & 07777);
  std::string err;
  bool saved = util::writeFileAtomic(path, content, mode, &err);
  check(saved, "保存失败：" + err);
  Json data = Json::object();
  data["saved"] = true;
  data["size"] = int64_t(content.size());
  return Response::ok(data);
}

Response filesCreate(Request &req) {
  auto body = req.json();
  std::string path = cleanPath(body.at("path").str());
  std::string type = body.at("type").str("file");
  if (type == "dir") {
    check(!util::exists(path), "目录已存在");
    check(util::mkdirp(path), "创建目录失败");
  } else {
    check(!util::exists(path), "文件已存在");
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644);
    check(fd >= 0, std::string("创建文件失败：") + strerror(errno));
    ::close(fd);
  }
  Json data = Json::object();
  data["path"] = path;
  return Response::ok(data);
}

Response filesRename(Request &req) {
  auto body = req.json();
  std::string path = cleanPath(body.at("path").str());
  std::string name = util::trim(body.at("name").str());
  check(!name.empty() && name != "." && name != ".." && name.find('/') == std::string::npos &&
            name.find('\0') == std::string::npos,
        "名称无效");
  std::string target = fs::path(path).parent_path().string() + "/" + name;
  struct stat tst{};
  // Use lstat so a dangling symlink at the destination is still treated as existing.
  check(::lstat(target.c_str(), &tst) != 0 && errno == ENOENT, "目标已存在：" + name);
  int rc = ::rename(path.c_str(), target.c_str());
  if (rc != 0) fail(std::string("重命名失败：") + strerror(errno));
  Json data = Json::object();
  data["path"] = target;
  return Response::ok(data);
}

Response filesDelete(Request &req) {
  auto body = req.json();
  check(body.at("paths").isArray(), "缺少要删除的文件");
  bool permanent = body.at("permanent").asBool(false);
  Json trashed = Json::array();
  Json failed = Json::array();
  for (auto &p : body.at("paths").arr()) {
    std::string path = cleanPath(p.str());
    if (path == "/") fail("不能删除根目录");
    int stErr = entryStatErr(path);
    if (stErr == ENOENT || stErr == ENOTDIR) continue;
    if (stErr != 0) {
      if (permanent) fail("无法访问路径：" + std::string(std::strerror(stErr)), 500);
      Json f = Json::object();
      f["path"] = path;
      f["error"] = "无法访问路径：" + std::string(std::strerror(stErr));
      failed.push(f);
      continue;
    }
    if (permanent) {
      std::error_code ec;
      fs::remove_all(path, ec);
      if (ec) fail("删除失败：" + ec.message());
      continue;
    }
    if (!util::mkdirp(trashDir())) {
      Json f = Json::object();
      f["path"] = path;
      f["error"] = "无法创建回收站目录";
      failed.push(f);
      continue;
    }
    std::string id = util::formatTime(util::nowSec(), "%Y%m%d%H%M%S") + "-" + util::randomHex(4);
    std::string dir = trashDir() + "/" + id;
    std::string base = fs::path(path).filename().string();
    if (base.empty()) base = "root";
    std::string safeBase = util::sanitizeName(base);
    std::string dest = dir + "/" + safeBase;
    std::error_code ec;

    // Persist the entry before touching the user's file: a file that was moved
    // without metadata could never be restored from the panel, so a metadata
    // failure must abort the move instead of losing the original location.
    fs::create_directories(dir, ec);
    if (ec) {
      Json f = Json::object();
      f["path"] = path;
      f["error"] = "无法创建回收站条目：" + ec.message();
      failed.push(f);
      continue;
    }
    Json meta = Json::object();
    meta["id"] = id;
    meta["orig"] = path;
    meta["name"] = safeBase;
    meta["deleted"] = util::nowSec();
    std::string metaErr;
    if (!util::writeFileAtomic(dir + "/.trash-meta.json", meta.dump(), 0600, &metaErr)) {
      std::error_code rmEc;
      fs::remove_all(dir, rmEc);
      Json f = Json::object();
      f["path"] = path;
      f["error"] = "无法写入回收站元数据：" + metaErr +
                   (rmEc ? ("（清理暂存目录失败：" + rmEc.message() + "）") : "");
      failed.push(f);
      continue;
    }

    fs::rename(path, dest, ec);
    std::string moveErr = ec ? ec.message() : "";
    if (ec) {
      auto r = util::execArgs({"mv", path, dest}, 60);
      if (!r.out.empty()) moveErr = r.timedOut ? ("移动超时：" + util::trim(r.out)) : util::trim(r.out);
      else if (r.timedOut) moveErr = "移动超时";
    }
    // Judge by verified filesystem state, not just the tool exit code.
    int destSt = entryStatErr(dest);
    int srcSt = entryStatErr(path);
    bool srcGone = (srcSt == ENOENT || srcSt == ENOTDIR);
    if (destSt == 0 && srcGone) {
      trashed.push(id);
      continue;
    }
    if (destSt == 0) {
      // A cross-device `mv` can move part of a tree and delete it from `src`
      // before failing: never remove_all(dest) here or that data is lost.
      Json f = Json::object();
      f["path"] = path;
      f["id"] = id;
      f["error"] = "移动未完成（" + moveErr + "），已移出的数据保留在回收站条目 " + id + " 中，请检查后恢复或清理";
      failed.push(f);
      continue;
    }
    std::error_code rmEc;
    fs::remove_all(dir, rmEc);
    Json f = Json::object();
    f["path"] = path;
    f["error"] = "移入回收站失败：" + moveErr + (rmEc ? ("（清理回收站暂存项失败：" + rmEc.message() + "）") : "");
    failed.push(f);
  }
  Json data = Json::object();
  data["trashed"] = trashed;
  data["failed"] = failed;
  if (!failed.arr().empty()) {
    Json j = Json::object();
    j["ok"] = false;
    j["error"] = "部分文件未能移入回收站：" + failed.arr().front().at("error").str();
    j["data"] = data;
    return Response::json(j, 500);
  }
  return Response::ok(data);
}

Json trashListJson() {
  Json arr = Json::array();
  std::error_code ec;
  if (!fs::is_directory(trashDir(), ec)) return arr;
  for (auto &e : fs::directory_iterator(trashDir(), ec)) {
    if (!e.is_directory()) continue;
    auto meta = Json::parseOr(util::readSmall(e.path().string() + "/.trash-meta.json"), Json::object());
    Json j = Json::object();
    j["id"] = e.path().filename().string();
    if (!meta.contains("orig")) {
      // An entry without metadata (interrupted move, manual tampering) still
      // holds a real file: surface it so it can be inspected and removed
      // instead of hiding it from the panel forever.
      std::string payload;
      std::error_code itEc;
      for (auto &f : fs::directory_iterator(e.path(), itEc)) {
        if (f.path().filename() == ".trash-meta.json") continue;
        payload = f.path().filename().string();
        break;
      }
      if (payload.empty()) continue;
      j["name"] = payload;
      j["orig"] = "";
      j["deleted"] = 0;
      j["orphan"] = true;
      j["missing"] = false;
      arr.push(j);
      continue;
    }
    j["name"] = fs::path(meta.at("orig").str()).filename().string();
    j["orig"] = meta.at("orig").str();
    j["deleted"] = meta.at("deleted").asInt();
    j["orphan"] = false;
    // A staged entry whose payload never arrived (or vanished) cannot be restored.
    std::string storedPath = e.path().string() + "/" + util::sanitizeName(meta.at("name").str());
    j["missing"] = entryStatErr(storedPath) != 0;
    arr.push(j);
  }
  return arr;
}

Response filesTrashList(Request &req) {
  (void)req;
  return Response::ok(trashListJson());
}

Response filesTrashRestore(Request &req) {
  auto body = req.json();
  check(body.at("ids").isArray(), "缺少回收站条目");
  Json restored = Json::array();
  Json failed = Json::array();
  for (auto &idv : body.at("ids").arr()) {
    std::string rawId = util::trim(idv.str());
    if (rawId.empty()) {
      Json f = Json::object();
      f["id"] = "";
      f["error"] = "条目 ID 不能为空";
      failed.push(f);
      continue;
    }
    std::string id = util::sanitizeName(rawId);
    std::string dir = trashDir() + "/" + id;
    auto meta = Json::parseOr(util::readSmall(dir + "/.trash-meta.json"), Json::object());
    if (!meta.contains("orig")) {
      Json f = Json::object();
      f["id"] = id;
      f["error"] = "条目缺少元数据，无法恢复原位置，请直接删除";
      failed.push(f);
      continue;
    }
    std::string src = dir + "/" + util::sanitizeName(meta.at("name").str());
    int srcSt = entryStatErr(src);
    if (srcSt != 0) {
      // Report a broken entry before mkdirp() creates directories at orig.
      Json f = Json::object();
      f["id"] = id;
      f["error"] = "回收站中的文件不存在或无法访问：" + src;
      failed.push(f);
      continue;
    }
    std::string orig = cleanPath(meta.at("orig").str());
    int origSt = entryStatErr(orig);
    if (orig == "/" || origSt == 0) {
      Json f = Json::object();
      f["id"] = id;
      f["error"] = "原位置已存在同名文件：" + orig;
      failed.push(f);
      continue;
    }
    if (origSt != ENOENT && origSt != ENOTDIR) {
      Json f = Json::object();
      f["id"] = id;
      f["error"] = "原位置无法访问：" + std::string(std::strerror(origSt));
      failed.push(f);
      continue;
    }
    std::string parentDir = fs::path(orig).parent_path().string();
    if (!util::mkdirp(parentDir)) {
      Json f = Json::object();
      f["id"] = id;
      f["error"] = "无法创建原目录：" + parentDir;
      failed.push(f);
      continue;
    }
    std::error_code ec;
    fs::rename(src, orig, ec);
    std::string renameErr = ec ? ec.message() : "";
    std::string moveErr = renameErr;
    if (ec) {
      auto r = util::execArgs({"mv", src, orig}, 60);
      if (!r.out.empty()) moveErr = r.timedOut ? ("移动超时：" + util::trim(r.out)) : util::trim(r.out);
      else if (r.timedOut) moveErr = "移动超时";
      else moveErr = renameErr;
    }
    // Keep the entry (and its metadata) whenever the filesystem does not show
    // the payload fully moved: partial cross-device copies stay recoverable.
    int origStAfter = entryStatErr(orig);
    int srcStAfter = entryStatErr(src);
    bool srcGone = (srcStAfter == ENOENT || srcStAfter == ENOTDIR);
    if (origStAfter != 0 || !srcGone) {
      Json f = Json::object();
      f["id"] = id;
      f["error"] = "恢复失败：" + moveErr;
      failed.push(f);
      continue;
    }
    std::error_code rmEc;
    fs::remove_all(dir, rmEc);
    if (rmEc) {
      // The file is back in place; a leftover entry is reported, not hidden.
      Json f = Json::object();
      f["id"] = id;
      f["error"] = "文件已恢复，但回收站条目清理失败：" + rmEc.message();
      failed.push(f);
    }
    restored.push(orig);
  }
  Json data = Json::object();
  data["restored"] = restored;
  data["failed"] = failed;
  if (!failed.arr().empty()) {
    Json j = Json::object();
    j["ok"] = false;
    j["error"] = "回收站恢复失败：" + failed.arr().front().at("error").str();
    j["data"] = data;
    return Response::json(j, 500);
  }
  return Response::ok(data);
}

Response filesTrashEmpty(Request &req) {
  (void)req;
  Json failed = Json::array();
  std::error_code ec;
  bool dirExists = fs::is_directory(trashDir(), ec);
  if (ec) fail("无法读取回收站目录：" + ec.message(), 500);
  // Remove entries one by one so a single failure does not hide the rest.
  if (dirExists) {
    for (auto &e : fs::directory_iterator(trashDir(), ec)) {
      std::error_code rmEc;
      fs::remove_all(e.path(), rmEc);
      if (rmEc) {
        Json f = Json::object();
        f["id"] = e.path().filename().string();
        f["error"] = rmEc.message();
        failed.push(f);
      }
    }
    if (ec) fail("读取回收站目录失败：" + ec.message(), 500);
  }
  if (!util::mkdirp(trashDir())) fail("无法创建回收站目录", 500);
  if (!failed.arr().empty()) {
    Json data = Json::object();
    data["failed"] = failed;
    Json j = Json::object();
    j["ok"] = false;
    j["error"] = "部分回收站条目删除失败：" + failed.arr().front().at("error").str();
    j["data"] = data;
    return Response::json(j, 500);
  }
  return Response::ok();
}

Response filesTrashDelete(Request &req) {
  std::string rawId = util::trim(req.param("id"));
  if (rawId.empty()) fail("缺少回收站条目 ID");
  std::string id = util::sanitizeName(rawId);
  std::string target = trashDir() + "/" + id;
  std::error_code ec;
  fs::remove_all(target, ec);
  if (ec) fail("删除回收站条目失败：" + ec.message(), 500);
  if (entryStatErr(target) == 0) fail("删除回收站条目失败：条目仍然存在", 500);
  return Response::ok();
}

Response filesCopyMove(Request &req) {
  auto body = req.json();
  bool move = req.path == "/api/files/move";
  std::string target = cleanPath(body.at("target").str());
  check(util::isDir(target), "目标目录不存在");
  check(body.at("paths").isArray(), "缺少文件列表");
  Json done = Json::array();
  for (auto &p : body.at("paths").arr()) {
    std::string src = cleanPath(p.str());
    if (src == "/") fail("不能复制或移动根目录");
    std::string dest = (target == "/" ? std::string() : target) + "/" + fs::path(src).filename().string();
    if (dest == src) continue;
    check(!util::startsWith(dest + "/", src + "/"), "不能将目录复制或移动到其自身内部");
    if (util::exists(dest)) fail("目标已存在同名文件：" + dest);
    if (move) {
      std::error_code ec;
      fs::rename(src, dest, ec);
      if (ec) {
        auto r = util::execArgs({"mv", src, dest}, 120);
        if (r.code != 0) fail("移动失败：" + r.out);
      }
    } else {
      auto r = util::execArgs({"cp", "-a", src, dest}, 600);
      if (r.code != 0) fail("复制失败：" + r.out);
    }
    done.push(dest);
  }
  Json data = Json::object();
  data["done"] = done;
  return Response::ok(data);
}

Response filesChmod(Request &req) {
  auto body = req.json();
  std::string path = cleanPath(body.at("path").str());
  std::string mode = body.at("mode").str();
  check(!mode.empty() && mode.size() <= 4 && mode.find_first_not_of("01234567") == std::string::npos, "权限格式无效（如 755）");
  int m = 0;
  for (char c : mode) m = m * 8 + (c - '0');
  int rc = ::chmod(path.c_str(), mode_t(m));
  if (rc != 0) fail(std::string("修改权限失败：") + strerror(errno));
  return Response::ok();
}

Response filesCompress(Request &req) {
  auto body = req.json();
  std::string format = body.at("format").str("zip");
  check(body.at("paths").isArray() && body.at("paths").size() > 0, "请选择要压缩的文件");
  std::string target = util::trim(body.at("target").str());
  if (target.empty()) {
    std::string first = cleanPath(body.at("paths").arr()[0].str());
    target = fs::path(first).parent_path().string() + "/" + fs::path(first).filename().string() +
             (format == "zip" ? ".zip" : ".tar.gz");
  }
  target = cleanPath(target);
  check(!util::exists(target), "目标文件已存在");
  // Refuse to write the archive inside a directory that is being compressed, which
  // would make the compressor include its own growing output.
  {
    std::string targetAbs = fs::path(target).lexically_normal().string();
    for (auto &p : body.at("paths").arr()) {
      std::string srcAbs = fs::path(cleanPath(p.str())).lexically_normal().string();
      while (srcAbs.size() > 1 && srcAbs.back() == '/') srcAbs.pop_back();
      if (targetAbs == srcAbs ||
          (util::isDir(srcAbs) && util::startsWith(targetAbs, srcAbs + "/")))
        fail("目标文件不能位于被压缩目录内部");
    }
  }
  util::ExecResult r;
  if (format == "zip") {
    std::string parent = fs::path(cleanPath(body.at("paths").arr()[0].str())).parent_path().string();
    bool sameParent = true;
    for (auto &p : body.at("paths").arr()) {
      if (fs::path(cleanPath(p.str())).parent_path().string() != parent) sameParent = false;
    }
    if (sameParent) {
      std::string cmd = "cd " + util::shellQuote(parent) + " && zip -r -q " + util::shellQuote(target);
      for (auto &p : body.at("paths").arr()) cmd += " " + util::shellQuote(fs::path(cleanPath(p.str())).filename().string());
      r = util::execArgs({"sh", "-c", cmd}, 1800);
    } else {
      std::vector<std::string> args = {"zip", "-r", "-q", target};
      for (auto &p : body.at("paths").arr()) args.push_back(cleanPath(p.str()));
      r = util::execArgs(args, 1800);
    }
  } else {
    // group by parent directory so stored paths stay relative
    std::string parent = fs::path(cleanPath(body.at("paths").arr()[0].str())).parent_path().string();
    std::vector<std::string> args = {"tar", "czf", target, "-C", parent};
    bool sameParent = true;
    for (auto &p : body.at("paths").arr()) {
      if (fs::path(cleanPath(p.str())).parent_path().string() != parent) sameParent = false;
    }
    if (sameParent) {
      args.push_back("--");
      for (auto &p : body.at("paths").arr()) args.push_back(fs::path(cleanPath(p.str())).filename().string());
    } else {
      args = {"tar", "czf", target, "--"};
      for (auto &p : body.at("paths").arr()) args.push_back(cleanPath(p.str()));
    }
    r = util::execArgs(args, 1800);
  }
  if (r.code != 0) fail("压缩失败：" + r.out);
  Json data = Json::object();
  data["target"] = target;
  return Response::ok(data);
}

Response filesDecompress(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  auto body = req.json();
  std::string path = cleanPath(body.at("path").str());
  std::string target = cleanPath(body.at("target").str().empty() ? fs::path(path).parent_path().string() : body.at("target").str());
  check(util::exists(path), "压缩包不存在");
  check(util::exists("/usr/bin/python3"), "安全解压需要系统 Python 3");
  auto r = util::execArgs({"/usr/bin/python3", "-I", "-S", "-c", kArchiveHelper, "extract", path, target}, 1800);
  if (r.code != 0) fail("解压失败：" + r.out);
  Json data = Json::object();
  data["target"] = target;
  return Response::ok(data);
}

Response filesUpload(Request &req) {
  std::string dir = cleanPath(req.queryParam("path", kWebRoot));
  std::string name = req.queryParam("name");
  check(!name.empty() && name != "." && name != ".." && name.find('/') == std::string::npos && name.find('\0') == std::string::npos,
        "文件名无效");
  check(util::isDir(dir), "上传目录不存在");
  std::string dest = dir + "/" + name;
  if (req.queryParam("overwrite") != "1") check(!util::exists(dest), "目标文件已存在：" + name);
  int64_t uploadedSize = 0;
  if (!req.body_file.empty()) {
    bool moved = moveFileAtomicStream(req.body_file, dest, 0644, uploadedSize);
    check(moved, "写入文件失败（磁盘空间或权限不足）");
    req.body_file.clear();
  } else {
    check(util::writeFileAtomic(dest, req.body, 0644), "写入文件失败（磁盘空间或权限不足）");
    uploadedSize = int64_t(req.body.size());
  }
  Json data = Json::object();
  data["path"] = dest;
  data["size"] = uploadedSize;
  return Response::ok(data);
}

Response filesDownload(Request &req) {
  std::string path = cleanPath(req.queryParam("path"));
  struct stat st{};
  check(::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode), "文件不存在", 404);
  return Response::file(path, fs::path(path).filename().string());
}

Response filesSearch(Request &req) {
  std::string path = cleanPath(req.queryParam("path", kWebRoot));
  std::string q = util::lower(util::trim(req.queryParam("q")));
  check(!q.empty(), "请输入搜索关键词");
  check(util::isDir(path), "目录不存在");
  Json results = Json::array();
  int visited = 0;
  std::error_code ec;
  for (auto it = fs::recursive_directory_iterator(path, fs::directory_options::skip_permission_denied, ec);
       it != fs::recursive_directory_iterator() && results.size() < 200 && visited < 20000; it.increment(ec), ++visited) {
    if (ec) {
      ec.clear();
      continue;
    }
    if (it.depth() > 6) {
      it.disable_recursion_pending();
      continue;
    }
    auto name = it->path().filename().string();
    if (name == "node_modules" || name == ".git") {
      if (it->is_directory()) it.disable_recursion_pending();
      continue;
    }
    if (util::lower(name).find(q) != std::string::npos) {
      struct stat st{};
      if (::lstat(it->path().c_str(), &st) == 0) results.push(entryJson(it->path().string(), name, st));
    }
  }
  Json data = Json::object();
  data["items"] = results;
  return Response::ok(data);
}

// ------------------------- cron -------------------------

bool validCronExpr(const std::string &expr, std::string &err) {
  auto fields = util::split(util::trim(expr), ' ', false);
  if (fields.size() != 5) {
    err = "Cron 表达式需要 5 个字段（分 时 日 月 周）";
    return false;
  }
  const int minv[5] = {0, 0, 1, 1, 0};
  const int maxv[5] = {59, 23, 31, 12, 7};
  for (int i = 0; i < 5; ++i) {
    const auto &f = fields[size_t(i)];
    if (f.find_first_not_of("0123456789*,-/") != std::string::npos) {
      err = "Cron 表达式包含非法字符：" + f;
      return false;
    }
    auto parseNum = [&](const std::string &t, int &out) {
      if (t.empty() || t.size() > 6 || t.find_first_not_of("0123456789") != std::string::npos) return false;
      out = std::stoi(t);
      return true;
    };
    for (const auto &item : util::split(f, ',', true)) {
      if (item.empty()) {
        err = "Cron 字段包含空项：" + f;
        return false;
      }
      auto slash = item.find('/');
      std::string base = slash == std::string::npos ? item : item.substr(0, slash);
      if (slash != std::string::npos) {
        std::string stepText = item.substr(slash + 1);
        if (stepText.empty() || stepText.find('/') != std::string::npos) {
          err = "Cron 步长格式无效：" + f;
          return false;
        }
        int step = 0;
        if (!parseNum(stepText, step) || step < 1 || step > maxv[i]) {
          err = "Cron 步长超出范围：" + f;
          return false;
        }
      }
      if (base == "*") continue;
      auto dash = base.find('-');
      std::string loText = dash == std::string::npos ? base : base.substr(0, dash);
      std::string hiText = dash == std::string::npos ? base : base.substr(dash + 1);
      int lo = 0, hi = 0;
      if (!parseNum(loText, lo) || !parseNum(hiText, hi)) {
        err = "Cron 字段格式无效：" + f;
        return false;
      }
      if (lo < minv[i] || lo > maxv[i] || hi < minv[i] || hi > maxv[i]) {
        err = "Cron 字段超出范围：" + f;
        return false;
      }
      if (dash != std::string::npos && lo > hi) {
        err = "Cron 范围起点大于终点：" + f;
        return false;
      }
    }
  }
  return true;
}

void syncCron() {
  std::string out = "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n";
  util::mkdirp(logsDir());
  for (auto &r : db().query("SELECT id,expr,command FROM crontab WHERE enabled=1 ORDER BY id")) {
    std::string cmd = r.get("command");
    std::string quot = util::shellQuote(cmd);
    quot = util::replaceAll(quot, "%", "\\%");
    std::string log = logsDir() + "/cron-" + r.get("id") + ".log";
    out += r.get("expr") + " root /bin/sh -c " + quot + " >> " + util::shellQuote(log) + " 2>&1\n";
  }
  util::writeFileAtomic(kEtcCron, out, 0644);
  auto st = util::execArgs({"systemctl", "is-active", "cron"}, 5);
  if (util::trim(st.out) != "active") util::execArgs({"systemctl", "start", "cron"}, 10);
}

Json cronJson(const Db::Row &r) {
  Json j = Json::object();
  j["id"] = r.getInt("id");
  j["name"] = r.get("name");
  j["expr"] = r.get("expr");
  auto command = r.get("command");
  auto masked = redactSecrets(command);
  j["command"] = masked;
  j["command_masked"] = masked != command;
  j["enabled"] = r.getInt("enabled") == 1;
  j["remark"] = r.get("remark");
  j["last_run"] = r.getInt("last_run");
  j["last_status"] = r.get("last_status");
  j["created"] = r.getInt("created");
  return j;
}

Response cronList(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  Json arr = Json::array();
  for (auto &r : db().query("SELECT * FROM crontab ORDER BY id DESC")) arr.push(cronJson(r));
  return Response::ok(arr);
}

Response cronCreate(Request &req) {
  auto body = req.json();
  std::string name = util::trim(body.at("name").str());
  std::string expr = util::trim(body.at("expr").str());
  std::string command = util::trim(body.at("command").str());
  std::string remark = body.at("remark").str();
  check(!name.empty(), "请填写任务名称");
  check(!command.empty(), "请填写执行命令");
  checkNoNewline(command, "执行命令不能包含换行符");
  std::string err;
  if (!validCronExpr(expr, err)) fail(err);
  bool enabled = body.contains("enabled") ? body.at("enabled").asBool(true) : true;
  db().insert("INSERT INTO crontab(name,expr,command,enabled,remark,created) VALUES(?,?,?,?,?,?)",
              {name, expr, command, enabled ? "1" : "0", remark, std::to_string(util::nowSec())});
  syncCron();
  return Response::ok();
}

Response cronUpdate(Request &req) {
  auto body = req.json();
  std::string id = req.param("id");
  auto rows = db().query("SELECT * FROM crontab WHERE id=?", {id});
  if (rows.empty()) fail("任务不存在", 404);
  std::string name = body.contains("name") ? util::trim(body.at("name").str()) : rows[0].get("name");
  std::string expr = body.contains("expr") ? util::trim(body.at("expr").str()) : rows[0].get("expr");
  std::string command = body.contains("command") ? util::trim(body.at("command").str()) : rows[0].get("command");
  std::string remark = body.contains("remark") ? body.at("remark").str() : rows[0].get("remark");
  check(!name.empty() && !command.empty(), "名称和命令不能为空");
  checkNoNewline(command, "执行命令不能包含换行符");
  std::string err;
  if (!validCronExpr(expr, err)) fail(err);
  db().insert("UPDATE crontab SET name=?,expr=?,command=?,remark=? WHERE id=?", {name, expr, command, remark, id});
  syncCron();
  return Response::ok();
}

Response cronDelete(Request &req) {
  db().insert("DELETE FROM crontab WHERE id=?", {req.param("id")});
  syncCron();
  return Response::ok();
}

Response cronToggle(Request &req) {
  auto rows = db().query("SELECT enabled FROM crontab WHERE id=?", {req.param("id")});
  if (rows.empty()) fail("任务不存在", 404);
  int next = rows[0].getInt("enabled") == 1 ? 0 : 1;
  db().insert("UPDATE crontab SET enabled=? WHERE id=?", {std::to_string(next), req.param("id")});
  syncCron();
  Json j = Json::object();
  j["enabled"] = next == 1;
  return Response::ok(j);
}

Response cronRun(Request &req) {
  std::string id = req.param("id");
  auto rows = db().query("SELECT * FROM crontab WHERE id=?", {id});
  if (rows.empty()) fail("任务不存在", 404);
  std::string command = rows[0].get("command");
  std::string log = logsDir() + "/cron-" + id + ".log";
  util::mkdirp(logsDir());
  db().insert("UPDATE crontab SET last_run=? WHERE id=?", {std::to_string(util::nowSec()), id});
  std::string name = rows[0].get("name");
  auto task = startTask("计划任务：" + name, "cron", [command, log, id](Task &task) {
    std::ofstream out(log, std::ios::app);
    out << "---- " << util::formatLocal(util::nowSec()) << " ----\n";
    task.append("$ " + redactSecrets(command));
    int rc = util::runStream(
        command,
        [&](const std::string &line) {
          task.append(line);
          out << redactSecrets(line) << "\n";
        },
        [&](pid_t pid) { task.pid->store(int(pid)); }, 3600, &task.cancel);
    out << "(exit " << rc << ")\n";
    try {
      db().insert("UPDATE crontab SET last_status=? WHERE id=?", {rc == 0 ? "success" : "failed:" + std::to_string(rc), id});
    } catch (...) {
    }
    return rc;
  });
  // Return the task so the web UI can open the task center and stream its log.
  return Response::ok(taskToJson(*task));
}

Response cronLogs(Request &req) {
  check(auth::isAdmin(req), "仅管理员可访问", 403);
  std::string path = logsDir() + "/cron-" + util::sanitizeName(req.param("id")) + ".log";
  Json arr = Json::array();
  for (const auto &line : util::tailLines(path, 256 * 1024, 300)) arr.push(redactSecrets(line));
  return Response::ok(arr);
}

} // namespace

void registerFileRoutes() {
  auto &r = router();
  r.add("GET", "/api/files", filesList);
  r.add("GET", "/api/files/read", filesRead);
  r.add("POST", "/api/files/write", filesWrite);
  r.add("POST", "/api/files/create", filesCreate);
  r.add("POST", "/api/files/rename", filesRename);
  r.add("POST", "/api/files/delete", filesDelete);
  r.add("POST", "/api/files/copy", filesCopyMove);
  r.add("POST", "/api/files/move", filesCopyMove);
  r.add("POST", "/api/files/chmod", filesChmod);
  r.add("POST", "/api/files/compress", filesCompress);
  r.add("POST", "/api/files/decompress", filesDecompress);
  r.add("POST", "/api/files/upload", filesUpload);
  r.add("GET", "/api/files/download", filesDownload);
  r.add("GET", "/api/files/search", filesSearch);
  r.add("GET", "/api/files/trash", filesTrashList);
  r.add("POST", "/api/files/trash/restore", filesTrashRestore);
  r.add("POST", "/api/files/trash/empty", filesTrashEmpty);
  r.add("DELETE", "/api/files/trash/:id", filesTrashDelete);
  r.add("GET", "/api/cron", cronList);
  r.add("POST", "/api/cron", cronCreate);
  r.add("POST", "/api/cron/:id", cronUpdate);
  r.add("DELETE", "/api/cron/:id", cronDelete);
  r.add("POST", "/api/cron/:id/toggle", cronToggle);
  r.add("POST", "/api/cron/:id/run", cronRun);
  r.add("GET", "/api/cron/:id/logs", cronLogs);
}

} // namespace panel