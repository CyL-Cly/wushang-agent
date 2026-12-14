#include "agent.hpp"
#include <windows.h>
#include <taskschd.h>
#include <wrl/client.h>
#include <shlobj.h>
#include <filesystem>
namespace agent {
using Microsoft::WRL::ComPtr;
namespace {
struct Com {
  HRESULT result = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  ~Com() {
    if (SUCCEEDED(result))
      CoUninitialize();
  }
};
struct Bstr {
  BSTR text = nullptr;
  ~Bstr() { SysFreeString(text); }
  string value() const {
    if (!text)
      return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, text, SysStringLen(text), nullptr, 0, nullptr, nullptr);
    string result(len, 0);
    WideCharToMultiByte(CP_UTF8, 0, text, SysStringLen(text), result.data(), len, nullptr, nullptr);
    return result;
  }
};
// Never read task actions, arguments or credentials. Task Scheduler entries are inventory only.
void scan(ITaskFolder *folder, Rows &rows, unsigned depth) {
  if (depth > 12 || rows.size() >= 4096)
    return;
  ComPtr<IRegisteredTaskCollection> tasks;
  LONG count = 0;
  if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks)) && SUCCEEDED(tasks->get_Count(&count)))
    for (LONG i = 1; i <= count; ++i) {
      VARIANT item{};
      item.vt = VT_I4;
      item.lVal = i;
      ComPtr<IRegisteredTask> task;
      ComPtr<ITaskDefinition> def;
      ComPtr<ITriggerCollection> triggers;
      LONG total = 0;
      if (FAILED(tasks->get_Item(item, &task)) || FAILED(task->get_Definition(&def)) ||
          FAILED(def->get_Triggers(&triggers)) || FAILED(triggers->get_Count(&total)))
        continue;
      for (LONG j = 1; j <= total; ++j) {
        ComPtr<ITrigger> trigger;
        TASK_TRIGGER_TYPE2 type{};
        if (FAILED(triggers->get_Item(j, &trigger)) || FAILED(trigger->get_Type(&type)) ||
            (type != TASK_TRIGGER_BOOT && type != TASK_TRIGGER_LOGON))
          continue;
        Bstr name, path;
        VARIANT_BOOL enabled{};
        if (FAILED(task->get_Name(&name.text)) || FAILED(task->get_Path(&path.text)) ||
            path.value().size() > 980)
          break;
        auto &r = add(rows, "task:" + path.value(), name.value());
        labels(r)["source"] = "Task Scheduler";
        labels(r)["mode"] = type == TASK_TRIGGER_BOOT ? "boot" : "logon";
        if (SUCCEEDED(task->get_Enabled(&enabled)))
          labels(r)["status"] = enabled ? "enabled" : "disabled";
        break;
      }
    }
  ComPtr<ITaskFolderCollection> children;
  if (FAILED(folder->GetFolders(0, &children)) || FAILED(children->get_Count(&count)))
    return;
  for (LONG i = 1; i <= count; ++i) {
    VARIANT n{};
    n.vt = VT_I4;
    n.lVal = i;
    ComPtr<ITaskFolder> child;
    if (SUCCEEDED(children->get_Item(n, &child)))
      scan(child.Get(), rows, depth + 1);
  }
}
void folder(Rows &rows, const std::filesystem::path &dir, const string &owner) {
  std::error_code ec;
  std::filesystem::directory_iterator it(dir, ec), end;
  for (; !ec && it != end; it.increment(ec)) {
    auto name = it->path().filename().u8string();
    string label(reinterpret_cast<const char *>(name.data()), name.size());
    if (label == "desktop.ini" || label.size() > 750)
      continue;
    auto &r = add(rows, "folder:" + owner + ":" + label, label);
    labels(r)["source"] = "Startup";
    labels(r)["user"] = owner;
    labels(r)["status"] = "registered";
  }
}
} // namespace
void startupInventory(Rows &rows) {
  Com com;
  PWSTR common = nullptr;
  if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_CommonStartup, KF_FLAG_DONT_VERIFY, nullptr, &common))) {
    folder(rows, common, "System");
    CoTaskMemFree(common);
  }
  for (DWORD i = 0;; ++i) {
    wchar_t sid[256];
    DWORD n = 256;
    if (RegEnumKeyExW(HKEY_USERS, i, sid, &n, nullptr, nullptr, nullptr, nullptr))
      break;
    std::wstring user(sid);
    if (!user.starts_with(L"S-1-5-21-"))
      continue;
    std::wstring key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + user;
    wchar_t home[1024];
    DWORD bytes = sizeof home;
    if (!RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"ProfileImagePath",
                      RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, home, &bytes) &&
        home[1] == L':')
      folder(rows,
             std::filesystem::path(home) /
                 L"AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
             string(user.begin(), user.end()));
  }
  if (FAILED(com.result))
    return;
  ComPtr<ITaskService> svc;
  VARIANT empty{};
  if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&svc))) ||
      FAILED(svc->Connect(empty, empty, empty, empty)))
    return;
  Bstr root;
  root.text = SysAllocString(L"\\");
  ComPtr<ITaskFolder> base;
  if (SUCCEEDED(svc->GetFolder(root.text, &base)))
    scan(base.Get(), rows, 0);
}
} // namespace agent