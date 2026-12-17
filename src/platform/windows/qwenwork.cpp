#include "qwenwork.hpp"
#include "setup.hpp"
#include <windows.h>
#include <objbase.h>
#include <softpub.h>
#include <wintrust.h>
#include <curl/curl.h>
#include <fstream>

namespace agent::qwenwork {
namespace fs = std::filesystem;
namespace {
constexpr char url[] = "https://assets.qwenwork.cn/release/latest/qwenworkcn-setup-x64.exe"
                       "?spm=7054cd9.59a1dbd.0.0.3ad13c18RceAsD&response-content-disposition="
                       "attachment%3Bfilename%3Dqwenworkcn-adve7xhawkgpaa_setup-x64.exe";
constexpr curl_off_t maxBytes = 1024LL * 1024 * 1024;
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
std::atomic_bool busy{false};

struct Staging {
  fs::path dir, file;
  Staging() {
    // Use the same protected directory as the local configuration, never a shared temp path.
    GUID guid{};
    wchar_t name[40]{};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, name, 40))
      throw std::runtime_error("cannot create staging name");
    dir = fs::current_path() / name;
    file = dir / L"QwenWorkCN-setup.exe";
    if (!fs::create_directory(dir))
      throw std::runtime_error("cannot create staging directory");
  }
  ~Staging() {
    DeleteFileW(file.c_str());
    RemoveDirectoryW(dir.c_str());
  }
};
struct Download {
  std::ofstream stream;
  curl_off_t bytes = 0;
};
size_t writeChunk(char *data, size_t size, size_t count, void *ctx) noexcept {
  auto &out = *static_cast<Download *>(ctx);
  if (stopping || size != 1 || count > static_cast<size_t>(maxBytes - out.bytes) ||
      !out.stream.write(data, count))
    return 0;
  out.bytes += count;
  return count;
}
bool download(const fs::path &path) {
  Download out{std::ofstream(path, std::ios::binary)};
  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
  auto c = handle.get();
  if (!c || !out.stream)
    return false;
  curl_easy_setopt(c, CURLOPT_URL, url);
  curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
  curl_easy_setopt(c, CURLOPT_SSL_OPTIONS, long(CURLSSLOPT_NATIVE_CA));
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, 900L);
  curl_easy_setopt(c, CURLOPT_MAXFILESIZE_LARGE, maxBytes);
  curl_easy_setopt(c, CURLOPT_FAILONERROR, 1L);
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, writeChunk);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &out);
  const auto rc = curl_easy_perform(c);
  out.stream.close();
  long status = 0;
  return rc == CURLE_OK && out.stream && out.bytes > 0 &&
         curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK && status == 200;
}
bool isQwenWork(const fs::path &file) {
  DWORD unused{};
  DWORD size = GetFileVersionInfoSizeW(file.c_str(), &unused);
  if (!size || size > 1024 * 1024)
    return false;
  std::vector<BYTE> data(size);
  void *translations = nullptr;
  UINT bytes = 0;
  if (!GetFileVersionInfoW(file.c_str(), 0, size, data.data()) ||
      !VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", &translations, &bytes) || bytes < 4)
    return false;
  auto pair = static_cast<WORD *>(translations);
  wchar_t key[80]{};
  swprintf_s(key, L"\\StringFileInfo\\%04x%04x\\ProductName", pair[0], pair[1]);
  void *value = nullptr;
  UINT length = 0;
  return VerQueryValueW(data.data(), key, &value, &length) && length == std::size(L"QwenWorkCN") &&
         std::wstring_view(static_cast<wchar_t *>(value), length - 1) == L"QwenWorkCN";
}
string launchInstaller(const fs::path &file) {
  DWORD session = 0;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &session))
    return "failed";
  std::wstring cmd = L"\"" + file.wstring() + L"\" " + arguments(session == 0);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  if (!CreateProcessW(file.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr,
                      file.parent_path().c_str(), &startup, &process))
    return "launch_failed";
  CloseHandle(process.hThread);
  Handle child(process.hProcess, CloseHandle);
  DWORD code = 1;
  if (WaitForSingleObject(child.get(), INFINITE) != WAIT_OBJECT_0 || !GetExitCodeProcess(child.get(), &code))
    return "unknown";
  return code == 0 ? "ok" : "install_failed";
}
} // namespace

std::wstring arguments(bool service) { return service ? L"/S /allusers" : L"/S"; }

bool trusted(const fs::path &file) {
  WINTRUST_FILE_INFO info{sizeof(info)};
  info.pcwszFilePath = file.c_str();
  WINTRUST_DATA data{sizeof(data)};
  data.dwUIChoice = WTD_UI_NONE;
  data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
  data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
  data.dwUnionChoice = WTD_CHOICE_FILE;
  data.pFile = &info;
  data.dwStateAction = WTD_STATEACTION_VERIFY;
  GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  bool verified = false;
  if (WinVerifyTrust(nullptr, &action, &data) == ERROR_SUCCESS) {
    auto provider = WTHelperProvDataFromStateData(data.hWVTStateData);
    auto signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
    auto cert = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
    wchar_t publisher[128]{};
    if (cert && cert->pCert &&
        CertGetNameStringW(cert->pCert, CERT_NAME_ATTR_TYPE, 0, const_cast<char *>(szOID_ORGANIZATION_NAME),
                           publisher, 128) > 1)
      verified = std::wstring_view(publisher) == L"DingTalk Technology Co., Ltd.";
  }
  data.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(nullptr, &action, &data);
  return verified && isQwenWork(file);
}

string install(const std::function<bool()> &authorized, const Launch &launch) {
  if (!authorized())
    return "denied";
  Staging stage;
  if (!download(stage.file))
    return "download_failed";
  // Deny replacement and writes between Authenticode verification and process creation.
  HANDLE h = CreateFileW(stage.file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE)
    return "verify_failed";
  Handle lock(h, CloseHandle);
  if (!trusted(stage.file))
    return "verify_failed";
  if (!authorized())
    return "denied";
  return launch(stage.file);
}

std::future<ManagementResult> request(const string &id, std::weak_ptr<void> session) {
  if (busy.exchange(true))
    return {};
  try {
    std::packaged_task<ManagementResult()> job([id, session, server = config] {
      struct Release {
        ~Release() { busy = false; }
      } release;
      ManagementResult result;
      result.set_id(id);
      try {
        result.set_status(install(
            [&] {
              auto servers = setup::readServers();
              return !stopping && !session.expired() && server.management &&
                     std::ranges::find(servers, server) != servers.end();
            },
            launchInstaller));
      } catch (...) {
        result.set_status("failed");
      }
      return result;
    });
    auto future = job.get_future();
    std::thread(std::move(job)).detach();
    return future;
  } catch (...) {
    busy = false;
    throw;
  }
}
} // namespace agent::qwenwork
