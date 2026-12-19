#include "agent.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <dxgi1_2.h>
#include <wrl/client.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <winternl.h>
#include <d3dkmthk.h>
#include <powrprof.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <filesystem>
#include <memory>
#include <cmath>
namespace agent {
using namespace std;
static string utf(wstring_view v) {
  if (v.empty())
    return {};
  string out(WideCharToMultiByte(CP_UTF8, 0, v.data(), int(v.size()), nullptr, 0, nullptr, nullptr), 0);
  WideCharToMultiByte(CP_UTF8, 0, v.data(), int(v.size()), out.data(), int(out.size()), nullptr, nullptr);
  return out;
}
static uint64_t ticks(FILETIME f) { return uint64_t(f.dwHighDateTime) << 32 | f.dwLowDateTime; }
using Handle = unique_ptr<void, decltype(&CloseHandle)>;
static string path(HANDLE h) {
  wchar_t buf[4096];
  DWORD n = 4096;
  return QueryFullProcessImageNameW(h, 0, buf, &n) ? utf({buf, n}) : "";
}
static string account(HANDLE h) {
  HANDLE raw{};
  if (!OpenProcessToken(h, TOKEN_QUERY, &raw))
    return {};
  Handle token(raw, CloseHandle);
  DWORD n;
  alignas(TOKEN_USER) BYTE b[512];
  if (!GetTokenInformation(raw, TokenUser, b, sizeof b, &n))
    return {};
  wchar_t name[256], domain[256];
  DWORD a = 256, d = 256;
  SID_NAME_USE use;
  return LookupAccountSidW(nullptr, reinterpret_cast<TOKEN_USER *>(b)->User.Sid, name, &a, domain, &d, &use)
             ? utf(name)
             : "";
}
static string lower(string value) {
  for (char &c : value)
    c = char(tolower(static_cast<unsigned char>(c)));
  return value;
}
static bool manageable(HANDLE h, DWORD pid, const string &exe) {
  if (!config.management || exe.empty() || pid <= 4 || pid == GetCurrentProcessId())
    return false;
  auto normalized = lower(exe);
  if (normalized.find("\\windows defender") != string::npos || normalized.ends_with("\\wushang-agent.exe"))
    return false;
  BOOL critical = true;
  return IsProcessCritical(h, &critical) && !critical;
}
struct Usage {
  uint64_t cpu = 0, read = 0, write = 0;
  // Image path and account are fixed for a process instance (pid + start time).
  string path, user;
};
Rows processes() {
  Rows rows;
  static thread_local map<string, Usage> old;
  map<string, Usage> next;
  static thread_local auto last = Clock::now();
  auto now = Clock::now();
  double dt = chrono::duration<double>(now - last).count();
  last = now;
  Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0), CloseHandle);
  PROCESSENTRY32W p{sizeof p};
  if (!Process32FirstW(snap.get(), &p))
    throw runtime_error("snapshot");
  do {
    DWORD pid = p.th32ProcessID;
    Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid), CloseHandle);
    FILETIME start{}, exit{}, k{}, u{};
    bool valid = h && GetProcessTimes(h.get(), &start, &exit, &k, &u);
    auto key = to_string(pid) + ":" + to_string(ticks(start));
    auto &r = add(rows, key, utf(p.szExeFile));
    auto &m = metrics(r);
    auto &l = labels(r);
    m["pid"] = pid;
    m["ppid"] = p.th32ParentProcessID;
    m["threads"] = p.cntThreads;
    if (!valid)
      continue;
    m["started"] = double(ticks(start) / 10000000 - 11644473600ULL);
    auto cached = old.find(key);
    // Empty results are not cached: a later query may succeed once access is permitted.
    string pathValue = cached != old.end() && !cached->second.path.empty() ? cached->second.path : path(h.get());
    string userValue = cached != old.end() && !cached->second.user.empty() ? cached->second.user : account(h.get());
    l["path"] = pathValue;
    l["user"] = userValue;
    if (manageable(h.get(), pid, l["path"]))
      r.add_allowed(TERMINATE);
    PROCESS_MEMORY_COUNTERS pm{sizeof pm};
    if (GetProcessMemoryInfo(h.get(), &pm, sizeof pm))
      m["memory"] = double(pm.WorkingSetSize);
    DWORD handles;
    if (GetProcessHandleCount(h.get(), &handles))
      m["handles"] = handles;
    IO_COUNTERS io{};
    bool hasIO = GetProcessIoCounters(h.get(), &io);
    auto &v = next[key];
    v = {ticks(k) + ticks(u), io.ReadTransferCount, io.WriteTransferCount, std::move(pathValue),
         std::move(userValue)};
    if (cached != old.end() && dt > 0) {
      auto &b = cached->second;
      m["cpu"] = clamp((v.cpu - b.cpu) / 1e5 / dt / max(1u, thread::hardware_concurrency()), 0., 100.);
      if (hasIO && v.read >= b.read && v.write >= b.write) {
        m["read"] = (v.read - b.read) / dt;
        m["write"] = (v.write - b.write) / dt;
      }
    }
  } while (Process32NextW(snap.get(), &p));
  old = move(next);
  return rows;
}
string terminate(const Row &r) {
  DWORD pid = DWORD(r.metrics().at("pid"));
  Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid),
           CloseHandle);
  if (!h)
    return "denied";
  FILETIME start, exit, k, u;
  if (!GetProcessTimes(h.get(), &start, &exit, &k, &u) ||
      to_string(pid) + ":" + to_string(ticks(start)) != r.key() || path(h.get()) != r.labels().at("path"))
    return "changed";
  if (!manageable(h.get(), pid, path(h.get())))
    return "protected";
  if (!TerminateProcess(h.get(), 1))
    return "failed";
  return WaitForSingleObject(h.get(), 1500) == WAIT_OBJECT_0 ? "ok" : "unknown";
}
static wstring registry(HKEY root, const wchar_t *key, const wchar_t *value) {
  wchar_t b[512]{};
  DWORD n = sizeof b;
  return RegGetValueW(root, key, value, RRF_RT_REG_SZ, nullptr, b, &n) == ERROR_SUCCESS ? b : L"";
}
// Match DXGI adapters to PDH instances by LUID. A physical index alone is
// not unique on hybrid systems. Missing counters remain unknown.
static void adapterDetails(Rows &rows) {
  Microsoft::WRL::ComPtr<IDXGIFactory1> factory;
  if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory))))
    return;
  for (UINT i = 0; i < 64; ++i) {
    Microsoft::WRL::ComPtr<IDXGIAdapter1> adapter;
    if (FAILED(factory->EnumAdapters1(i, &adapter)))
      break;
    DXGI_ADAPTER_DESC1 desc{};
    if (FAILED(adapter->GetDesc1(&desc)) || desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE)
      continue;
    char id[64];
    sprintf_s(id, "gpu:luid_0x%08x_0x%08x_phys_0", UINT(desc.AdapterLuid.HighPart), desc.AdapterLuid.LowPart);
    auto it = rows.find(id);
    if (it == rows.end())
      continue;
    labels(it->second)["name"] = utf(desc.Description);
    auto &m = metrics(it->second);
    if (m.contains("dedicated") && desc.DedicatedVideoMemory)
      m["capacity"] = double(desc.DedicatedVideoMemory);
    D3DKMT_OPENADAPTERFROMLUID open{};
    open.AdapterLuid = desc.AdapterLuid;
    if (D3DKMTOpenAdapterFromLuid(&open) != 0)
      continue;
    D3DKMT_ADAPTER_PERFDATA data{};
    D3DKMT_QUERYADAPTERINFO query{open.hAdapter, KMTQAITYPE_ADAPTERPERFDATA, &data, sizeof(data)};
    if (!D3DKMTQueryAdapterInfo(&query) && data.Temperature && data.Temperature < 1600)
      m["temperature"] = data.Temperature / 10.;
    D3DKMT_CLOSEADAPTER close{open.hAdapter};
    D3DKMTCloseAdapter(&close);
  }
}
static void counters(Rows &rows, bool detailed, bool refreshGpu) {
  struct Query {
    PDH_HQUERY h{};
    map<string, PDH_HCOUNTER> items;
    Query(initializer_list<std::pair<string, const wchar_t *>> counters) {
      if (PdhOpenQueryW(nullptr, 0, &h))
        return;
      for (auto [key, name] : counters) {
        PDH_HCOUNTER c;
        if (!PdhAddEnglishCounterW(h, name, 0, &c))
          items[key] = c;
      }
    }
    ~Query() {
      if (h)
        PdhCloseQuery(h);
    }
  };
  static thread_local Query base({{"cpu", L"\\Processor(*)\\% Processor Time"},
                                  {"read", L"\\PhysicalDisk(*)\\Disk Read Bytes/sec"},
                                  {"write", L"\\PhysicalDisk(*)\\Disk Write Bytes/sec"},
                                  {"iops", L"\\PhysicalDisk(*)\\Disk Transfers/sec"},
                                  {"busy", L"\\PhysicalDisk(*)\\% Disk Time"}});
  static thread_local Query gpu({{"dedicated", L"\\GPU Adapter Memory(*)\\Dedicated Usage"},
                                 {"gpu", L"\\GPU Engine(*)\\Utilization Percentage"}});
  auto collect = [&](Query &q) {
    if (!q.h || PdhCollectQueryData(q.h))
      return;
    for (auto &[k, c] : q.items) {
      if (!detailed && k == "cpu")
        continue;
      DWORD bytes = 0, n = 0;
      if (PdhGetFormattedCounterArrayW(c, PDH_FMT_DOUBLE, &bytes, &n, nullptr) != PDH_MORE_DATA ||
          bytes > 8 << 20)
        continue;
      vector<unsigned char> buf(bytes);
      auto *v = reinterpret_cast<PDH_FMT_COUNTERVALUE_ITEM_W *>(buf.data());
      if (PdhGetFormattedCounterArrayW(c, PDH_FMT_DOUBLE, &bytes, &n, v))
        continue;
      for (DWORD i = 0; i < n; i++) {
        if (!v[i].szName || v[i].FmtValue.CStatus > 1 || !std::isfinite(v[i].FmtValue.doubleValue))
          continue;
        auto id = utf(v[i].szName);
        if (k == "gpu" || k == "dedicated") {
          // PDH may uppercase the hexadecimal digits in an adapter LUID.
          auto first = id.find("luid_");
          auto end = id.find("_phys_", first);
          if (first == string::npos || end == string::npos)
            continue;
          for (auto index = first; index < end; ++index)
            if (id[index] >= 'A' && id[index] <= 'F')
              id[index] += 'a' - 'A';
        }
        double val = v[i].FmtValue.doubleValue;
        if (id == "_Total")
          continue;
        if (k == "cpu") {
          if (auto cpu = rows.find("cpu"); cpu != rows.end())
            metrics(cpu->second)["core " + id] = val;
        } else if (k == "dedicated") {
          metrics(add(rows, "gpu:" + id, id))["dedicated"] = val;
        } else if (k == "gpu") {
          auto start = id.find("luid_");
          auto a = id.find("phys_");
          auto b = id.find("_eng_", a);
          if (start > a || a == string::npos || b == string::npos)
            continue;
          string gpu = "GPU " + id.substr(a + 5, b - a - 5);
          auto &m = metrics(add(rows, "gpu:" + id.substr(start, b - start), gpu));
          auto engine = id.substr(b + 5);
          m[engine] += val;
          m["gpu"] = min(100., max(m["gpu"], m[engine]));
        } else
          metrics(add(rows, "disk:" + id, "Disk " + id))[k] = val;
      }
    }
  };
  collect(base);
  if (refreshGpu)
    collect(gpu);
}
static void networkSample(Sample &a, bool detailed, Clock::time_point now) {
  PMIB_IF_TABLE2 table{};
  if (GetIfTable2(&table))
    return;
  unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> interfaces(table, FreeMibTable);
  // Keep a rate baseline for every interface across subscription changes.
  static thread_local Clock::time_point last{};
  static thread_local map<uint64_t, std::pair<uint64_t, uint64_t>> prev;
  double dt = chrono::duration<double>(now - last).count();
  auto &s = a.state;
  map<uint64_t, Row *> byLuid;
  decltype(prev) next;
  for (ULONG i = 0; i < table->NumEntries; i++) {
    const auto &v = table->Table[i];
    if (v.Type == IF_TYPE_SOFTWARE_LOOPBACK)
      continue;
    auto id = v.InterfaceLuid.Value;
    next.emplace(id, make_pair(v.InOctets, v.OutOctets));
    bool physical = v.InterfaceAndOperStatusFlags.HardwareInterface;
    string name;
    if (detailed || !config.interfaces.empty())
      name = utf(v.Alias);
    bool use = config.interfaces.empty() ? physical : config.interfaces.contains(name);
    if (use) {
      s.set_net_in_transfer(s.net_in_transfer() + v.InOctets);
      s.set_net_out_transfer(s.net_out_transfer() + v.OutOctets);
    }
    if (!use && !detailed)
      continue;
    Row *row = detailed ? &add(a.performance, "net:" + name, name) : nullptr;
    auto it = prev.find(id);
    if (dt > 0 && it != prev.end() && v.InOctets >= it->second.first &&
        v.OutOctets >= it->second.second) {
      double rx = (v.InOctets - it->second.first) / dt, tx = (v.OutOctets - it->second.second) / dt;
      if (use) {
        s.set_net_in_speed(s.net_in_speed() + uint64_t(rx));
        s.set_net_out_speed(s.net_out_speed() + uint64_t(tx));
      }
      if (row) {
        auto &m = metrics(*row);
        m["rx"] = rx;
        m["tx"] = tx;
      }
    }
    if (!row)
      continue;
    auto &r = *row;
    byLuid.emplace(id, &r);
    auto &m = metrics(r);
    m["in"] = double(v.InOctets);
    m["out"] = double(v.OutOctets);
    m["mtu"] = v.Mtu;
    m["packets"] = double(v.InUcastPkts + v.OutUcastPkts);
    m["dropped"] = double(v.InDiscards + v.OutDiscards);
    labels(r)["kind"] = physical ? "physical" : "virtual";
    if (v.PhysicalAddressLength == 6) {
      char mac[18];
      auto *x = v.PhysicalAddress;
      snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", x[0], x[1], x[2], x[3], x[4], x[5]);
      labels(r)["MAC"] = mac;
    }
    m["speed"] = double(v.ReceiveLinkSpeed);
    m["errors"] = double(v.InErrors + v.OutErrors);
    labels(r)["status"] = v.OperStatus == IfOperStatusUp ? "up" : "down";
  }
  prev.swap(next);
  last = now;
  if (!detailed)
    return;
  // Join unicast addresses to the rows above without enumerating adapters again.
  PMIB_UNICASTIPADDRESS_TABLE list{};
  if (GetUnicastIpAddressTable(AF_UNSPEC, &list))
    return;
  unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> addresses(list, FreeMibTable);
  for (ULONG i = 0; i < list->NumEntries; ++i) {
    const auto &addr = list->Table[i];
    auto it = byLuid.find(addr.InterfaceLuid.Value);
    if (it == byLuid.end())
      continue;
    const auto &sa = addr.Address;
    bool ipv4 = sa.si_family == AF_INET;
    char ip[64]{};
    if (getnameinfo(reinterpret_cast<const sockaddr *>(&sa), ipv4 ? sizeof(sa.Ipv4) : sizeof(sa.Ipv6),
                    ip, sizeof ip, nullptr, 0, NI_NUMERICHOST))
      continue;
    auto &field = labels(*it->second)[ipv4 ? "IPv4" : "IPv6"];
    if (!field.empty())
      field += ", ";
    field += ip;
  }
}
Sample systemSample(bool detailed) {
  Sample a;
  auto &h = a.host;
  auto &s = a.state;
  auto &rows = a.performance;
  h.set_platform("windows");
  wchar_t hostname[256];
  DWORD length = 256;
  if (GetComputerNameW(hostname, &length))
    h.set_hostname(utf(hostname));
  h.set_arch("amd64");
  h.set_version(WUSHANG_VERSION);
  OSVERSIONINFOW os{sizeof os};
  using Version = LONG(WINAPI *)(OSVERSIONINFOW *);
  auto get = reinterpret_cast<Version>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion"));
  if (get && get(&os) == 0)
    h.set_platform_version(to_string(os.dwMajorVersion) + "." + to_string(os.dwMinorVersion) + "." +
                           to_string(os.dwBuildNumber));
  static string model = utf(registry(
      HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString"));
  h.add_cpu(model);
  if (detailed) {
    auto &cpu = add(rows, "cpu", model);
    metrics(cpu)["cores"] = thread::hardware_concurrency();
    struct Power {
      ULONG id, maximum, current, limit, maxIdle, idle;
    };
    vector<Power> cores(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
    if (!cores.empty() && !CallNtPowerInformation(ProcessorInformation, nullptr, 0, cores.data(),
                                                  ULONG(sizeof(Power) * cores.size()))) {
      double freq = 0;
      for (auto &core : cores)
        freq += core.current;
      if (freq > 0)
        metrics(cpu)["mhz"] = freq / cores.size();
      if (cores[0].maximum)
        metrics(cpu)["max_mhz"] = cores[0].maximum;
    }
    DWORD bytes = 0;
    GetLogicalProcessorInformation(nullptr, &bytes);
    vector<SYSTEM_LOGICAL_PROCESSOR_INFORMATION> topology(bytes /
                                                          sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION));
    if (bytes && GetLogicalProcessorInformation(topology.data(), &bytes)) {
      for (auto &v : topology) {
        if (v.Relationship == RelationProcessorPackage)
          metrics(cpu)["sockets"]++;
        if (v.Relationship == RelationProcessorCore)
          metrics(cpu)["physical"]++;
        if (v.Relationship == RelationCache)
          metrics(cpu)["L" + to_string(v.Cache.Level)] += v.Cache.Size;
      }
    }
    labels(cpu)["virtualization"] =
        IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) ? "enabled" : "disabled";
  }
  s.set_uptime(GetTickCount64() / 1000);
  static auto boot = epoch() - s.uptime();
  h.set_boot_time(boot);
  FILETIME idle{}, kernel{}, user{};
  GetSystemTimes(&idle, &kernel, &user);
  uint64_t total = ticks(kernel) + ticks(user), free = ticks(idle);
  static thread_local uint64_t old = 0, oldFree = 0, oldKernel = 0;
  auto activeKernel = ticks(kernel) - free;
  if (old && total > old) {
    s.set_cpu(clamp(100. - 100. * (free - oldFree) / (total - old), 0., 100.));
    if (detailed) {
      auto &m = metrics(rows.at("cpu"));
      m["cpu"] = s.cpu();
      m["kernel"] = clamp(100. * (activeKernel - oldKernel) / (total - old), 0., 100.);
    }
  }
  oldKernel = activeKernel;
  old = total;
  oldFree = free;
  MEMORYSTATUSEX mem{sizeof mem};
  GlobalMemoryStatusEx(&mem);
  h.set_mem_total(mem.ullTotalPhys);
  s.set_mem_used(mem.ullTotalPhys - mem.ullAvailPhys);
  if (mem.ullTotalPageFile > mem.ullTotalPhys) {
    h.set_swap_total(mem.ullTotalPageFile - mem.ullTotalPhys);
    auto commit = mem.ullTotalPageFile - mem.ullAvailPageFile;
    if (commit > s.mem_used())
      s.set_swap_used(min<uint64_t>(h.swap_total(), commit - s.mem_used()));
  }
  PERFORMANCE_INFORMATION pi{sizeof pi};
  bool haveInfo = GetPerformanceInfo(&pi, sizeof pi);
  if (haveInfo)
    s.set_process_count(pi.ProcessCount);
  if (detailed) {
    auto &ram = metrics(add(rows, "memory", "Memory"));
    ram["memory"] = double(s.mem_used());
    ram["total"] = double(h.mem_total());
    ram["available"] = double(mem.ullAvailPhys);
    if (haveInfo) {
      auto &m = metrics(rows.at("cpu"));
      m["handles"] = pi.HandleCount;
      m["threads"] = pi.ThreadCount;
      ram["cached"] = double(pi.SystemCache * pi.PageSize);
      ram["commit"] = double(pi.CommitTotal * pi.PageSize);
    }
  }
  wchar_t drives[512]{};
  GetLogicalDriveStringsW(511, drives);
  for (auto *p = drives; *p; p += wcslen(p) + 1) {
    if (GetDriveTypeW(p) != DRIVE_FIXED)
      continue;
    string name = utf(p);
    ULARGE_INTEGER size, avail;
    if (!GetDiskFreeSpaceExW(p, nullptr, &size, &avail))
      continue;
    if (detailed) {
      auto &d = metrics(add(rows, "volume:" + name, name));
      d["total"] = double(size.QuadPart);
      d["used"] = double(size.QuadPart - avail.QuadPart);
    }
    if (config.disks.empty() || config.disks.contains(name)) {
      h.set_disk_total(h.disk_total() + size.QuadPart);
      s.set_disk_used(s.disk_used() + size.QuadPart - avail.QuadPart);
    }
  }
  auto now = Clock::now();
  networkSample(a, detailed, now);
  for (auto af : {AF_INET, AF_INET6}) {
    MIB_TCPSTATS t{};
    MIB_UDPSTATS u{};
    if (!GetTcpStatisticsEx(&t, af))
      s.set_tcp_conn_count(s.tcp_conn_count() + t.dwCurrEstab);
    if (!GetUdpStatisticsEx(&u, af))
      s.set_udp_conn_count(s.udp_conn_count() + u.dwNumAddrs);
  }
  static thread_local auto nextGPU = Clock::time_point{};
  static thread_local Rows gpuCache;
  bool refreshGpu = detailed || now >= nextGPU;
  counters(rows, detailed, refreshGpu);
  if (refreshGpu) {
    nextGPU = now + 10s;
    adapterDetails(rows);
    gpuCache.clear();
    for (auto &[key, row] : rows)
      if (key.starts_with("gpu:"))
        gpuCache[key] = row;
  } else
    rows.insert(gpuCache.begin(), gpuCache.end());
  if (detailed) {
    SYSTEM_POWER_STATUS b;
    if (GetSystemPowerStatus(&b) && b.BatteryLifePercent <= 100 && !(b.BatteryFlag & 128)) {
      auto &r = add(rows, "battery", "Battery");
      metrics(r)["battery"] = b.BatteryLifePercent;
      labels(r)["status"] = b.ACLineStatus ? "AC" : "DC";
    }
  }
  for (auto &[k, r] : rows)
    if (k.starts_with("gpu:") && r.metrics().contains("gpu")) {
      h.add_gpu(r.labels().at("name"));
      s.add_gpu(r.metrics().at("gpu"));
      auto *g = s.add_gpus();
      g->set_utilization(r.metrics().at("gpu"));
      if (r.metrics().contains("capacity")) {
        g->set_memory_total(uint64_t(r.metrics().at("capacity")) >> 20);
        g->set_memory_used(uint64_t(r.metrics().at("dedicated")) >> 20);
      }
      if (r.metrics().contains("temperature")) {
        auto *t = s.add_temperatures();
        t->set_name("GPU " + r.labels().at("name"));
        t->set_temperature(r.metrics().at("temperature"));
      }
    }
  return a;
}
Rows connections() {
  Rows rows;
  map<DWORD, string> names;
  Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0), CloseHandle);
  PROCESSENTRY32W p{sizeof p};
  if (Process32FirstW(snap.get(), &p))
    do {
      names[p.th32ProcessID] = utf(p.szExeFile);
    } while (Process32NextW(snap.get(), &p));
  // Reuse the table buffer across ticks instead of allocating one per address family.
  static thread_local vector<BYTE> buf;
  for (int family : {AF_INET, AF_INET6})
    for (bool tcp : {true, false}) {
      DWORD n = 0;
      auto load = [&](void *b) {
        return tcp ? GetExtendedTcpTable(b, &n, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0)
                   : GetExtendedUdpTable(b, &n, FALSE, family, UDP_TABLE_OWNER_PID, 0);
      };
      load(nullptr);
      if (!n)
        continue;
      if (buf.size() < n)
        buf.resize(n);
      n = DWORD(buf.size());
      if (load(buf.data()))
        continue;
      auto insert = [&](DWORD pid, void *local, DWORD port, void *remote, DWORD rport, DWORD state) {
        char src[64]{}, dst[64]{};
        inet_ntop(family, local, src, 64);
        if (remote)
          inet_ntop(family, remote, dst, 64);
        string protocol = tcp ? "TCP" : "UDP";
        auto &r = add(rows,
                      protocol + ":" + to_string(pid) + ":" + src + ":" + to_string(port) + ":" + dst + ":" +
                          to_string(rport),
                      names[pid]);
        auto &l = labels(r);
        auto &m = metrics(r);
        m["pid"] = pid;
        m["port"] = ntohs(USHORT(port));
        l["protocol"] = protocol;
        l["family"] = family == AF_INET ? "IPv4" : "IPv6";
        l["local"] = src;
        if (remote) {
          l["remote"] = dst;
          m["remotePort"] = ntohs(USHORT(rport));
          static const char *states[] = {
              "",          "CLOSED",     "LISTEN",  "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED", "FIN_WAIT1",
              "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT",    "DELETE"};
          if (state < size(states))
            l["status"] = states[state];
        }
      };
      auto each = [&]<class T>(T *t) {
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
          auto &v = t->table[i];
          if constexpr (is_same_v<T, MIB_TCPTABLE_OWNER_PID>)
            insert(v.dwOwningPid, &v.dwLocalAddr, v.dwLocalPort, &v.dwRemoteAddr, v.dwRemotePort, v.dwState);
          else if constexpr (is_same_v<T, MIB_TCP6TABLE_OWNER_PID>)
            insert(v.dwOwningPid, v.ucLocalAddr, v.dwLocalPort, v.ucRemoteAddr, v.dwRemotePort, v.dwState);
          else if constexpr (is_same_v<T, MIB_UDPTABLE_OWNER_PID>)
            insert(v.dwOwningPid, &v.dwLocalAddr, v.dwLocalPort, nullptr, 0, 0);
          else
            insert(v.dwOwningPid, v.ucLocalAddr, v.dwLocalPort, nullptr, 0, 0);
        }
      };
      if (family == AF_INET) {
        if (tcp)
          each((MIB_TCPTABLE_OWNER_PID *)buf.data());
        else
          each((MIB_UDPTABLE_OWNER_PID *)buf.data());
      } else if (tcp)
        each((MIB_TCP6TABLE_OWNER_PID *)buf.data());
      else
        each((MIB_UDP6TABLE_OWNER_PID *)buf.data());
    }
  return rows;
}
using Service = unique_ptr<remove_pointer_t<SC_HANDLE>, decltype(&CloseServiceHandle)>;
static bool permitted(const string &name) {
  static const set<string> critical{
      "wushangagent", "rpcss",        "eventlog",   "winmgmt",  "windefend",   "securityhealthservice",
      "mpssvc",       "bfe",          "netlogon",   "samss",    "lsm",         "dcomlaunch"};
  return config.management && !critical.contains(lower(name));
}
static void listRun(Rows &rows, HKEY root, wstring base, string owner) {
  HKEY key{};
  if (RegOpenKeyExW(root, (base + L"Software\\Microsoft\\Windows\\CurrentVersion\\Run").c_str(), 0, KEY_READ,
                    &key))
    return;
  for (DWORD i = 0;; i++) {
    wchar_t name[1024];
    DWORD n = 1024;
    if (RegEnumValueW(key, i, name, &n, nullptr, nullptr, nullptr, nullptr))
      break;
    if (utf(name).size() > 720)
      continue;
    auto &r = add(rows, "run:" + owner + ":" + utf(name), utf(name));
    labels(r)["source"] = "Run";
    labels(r)["user"] = owner;
    labels(r)["status"] = "registered";
  }
  RegCloseKey(key);
}
void startupInventory(Rows &);
// Static configuration of one service; refreshed periodically, bypassed for management actions.
struct ServiceConfig {
  Clock::time_point expires{};
  DWORD startType = 0;
  bool delayed = false;
  bool hasUser = false, hasIdentity = false, hasDescription = false;
  string user, identity, description;
};
static bool readServiceConfig(SC_HANDLE scm, LPCWSTR serviceName, ServiceConfig &cfg,
                              Clock::time_point expires) {
  Service h(OpenServiceW(scm, serviceName, SERVICE_QUERY_CONFIG), CloseServiceHandle);
  if (!h)
    return false;
  alignas(QUERY_SERVICE_CONFIGW) BYTE bytes[8192];
  DWORD n;
  auto *q = (QUERY_SERVICE_CONFIGW *)bytes;
  if (!QueryServiceConfigW(h.get(), q, sizeof bytes, &n))
    return false;
  SERVICE_DELAYED_AUTO_START_INFO delayed{};
  QueryServiceConfig2W(h.get(), SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                       reinterpret_cast<BYTE *>(&delayed), sizeof delayed, &n);
  cfg.expires = expires;
  cfg.startType = q->dwStartType;
  cfg.delayed = delayed.fDelayedAutostart != FALSE;
  cfg.hasUser = q->lpServiceStartName != nullptr;
  if (q->lpServiceStartName)
    cfg.user = utf(q->lpServiceStartName);
  cfg.hasIdentity = q->lpBinaryPathName != nullptr;
  if (q->lpBinaryPathName)
    cfg.identity = to_string(hash<wstring>{}(wstring(q->lpBinaryPathName) + L"|" +
                                             (q->lpServiceStartName ? q->lpServiceStartName : L"")));
  cfg.hasDescription = false;
  if (QueryServiceConfig2W(h.get(), SERVICE_CONFIG_DESCRIPTION, bytes, sizeof bytes, &n)) {
    auto *d = reinterpret_cast<SERVICE_DESCRIPTIONW *>(bytes);
    if (d->lpDescription) {
      cfg.description = utf(wstring_view(d->lpDescription).substr(0, 500));
      cfg.hasDescription = true;
    }
  }
  return true;
}
static Rows servicesImpl(bool startup, bool refresh) {
  Rows rows;
  Service scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT),
              CloseServiceHandle);
  if (!scm)
    throw runtime_error("SCM");
  vector<BYTE> b(256 * 1024);
  DWORD size = 0, count = 0, resume = 0;
  bool more;
  static thread_local map<string, ServiceConfig> cached;
  set<string> present;
  auto now = Clock::now();
  do {
    BOOL ok = EnumServicesStatusExW(scm.get(), SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                    b.data(), DWORD(b.size()), &size, &count, &resume, nullptr);
    more = !ok && GetLastError() == ERROR_MORE_DATA;
    if (!ok && !more)
      throw runtime_error("SCM");
    auto *v = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW *>(b.data());
    for (DWORD i = 0; i < count; i++) {
      auto &item = v[i];
      auto name = utf(item.lpServiceName);
      present.insert(name);
      auto &r = add(rows, "svc:" + name, utf(item.lpDisplayName));
      auto &l = labels(r);
      l["service"] = name;
      l["source"] = "SCM";
      auto state = item.ServiceStatusProcess.dwCurrentState;
      if (auto pid = item.ServiceStatusProcess.dwProcessId)
        metrics(r)["pid"] = pid;
      l["status"] = state == SERVICE_RUNNING   ? "running"
                    : state == SERVICE_STOPPED ? "stopped"
                    : state == SERVICE_PAUSED  ? "paused"
                                               : "pending";
      auto it = cached.find(name);
      if (refresh || it == cached.end() || now >= it->second.expires) {
        ServiceConfig cfg;
        auto ttl = 30s + chrono::seconds(hash<string>{}(name) % 10);
        if (!readServiceConfig(scm.get(), item.lpServiceName, cfg, now + ttl)) {
          cached.erase(name);
          continue;
        }
        it = cached.insert_or_assign(name, std::move(cfg)).first;
      }
      const auto &cfg = it->second;
      auto type = cfg.startType;
      l["mode"] = type == SERVICE_AUTO_START ? (cfg.delayed ? "delayed" : "auto")
                  : type == SERVICE_DISABLED ? "disabled"
                                             : "manual";
      if (cfg.hasUser)
        l["user"] = cfg.user;
      if (startup)
        l["status"] = type == SERVICE_AUTO_START ? "enabled" : "disabled";
      if (permitted(name) && cfg.hasIdentity) {
        l["identity"] = cfg.identity;
        grantServiceActions(r, startup, type != SERVICE_DISABLED,
                            (item.ServiceStatusProcess.dwControlsAccepted & SERVICE_ACCEPT_STOP) != 0);
      }
      if (cfg.hasDescription)
        l["description"] = cfg.description;
    }
  } while (more);
  if (startup) {
    startupInventory(rows);
    listRun(rows, HKEY_LOCAL_MACHINE, L"", "System");
    for (DWORD i = 0;; i++) {
      wchar_t sid[256];
      DWORD n = 256;
      if (RegEnumKeyExW(HKEY_USERS, i, sid, &n, nullptr, nullptr, nullptr, nullptr))
        break;
      if (wstring_view(sid).starts_with(L"S-1-5-21-"))
        listRun(rows, HKEY_USERS, wstring(sid) + L"\\", utf(sid));
    }
  }
  erase_if(cached, [&](const auto &kv) { return !present.contains(kv.first); });
  return rows;
}
Rows services(bool startup) { return servicesImpl(startup, false); }
string control(const Row &r, Action a) {
  bool startup = a == ENABLE || a == DISABLE;
  // Management checks always read SCM fresh; the display cache must not authorize an action.
  auto rows = servicesImpl(startup, true);
  if (!rows.contains(r.key()))
    return "missing";
  auto &now = rows.at(r.key());
  if (!ranges::equal(r.allowed(), now.allowed()) || !now.labels().contains("identity") ||
      now.labels().at("identity") != r.labels().at("identity"))
    return "changed";
  auto name = r.labels().at("service");
  if (!permitted(name))
    return "protected";
  wstring wname(name.size(), L'\0');
  int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), int(name.size()),
                                   wname.data(), int(wname.size()));
  if (!length)
    return "changed";
  wname.resize(length);
  Service scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT), CloseServiceHandle);
  DWORD access = startup ? SERVICE_CHANGE_CONFIG : SERVICE_QUERY_STATUS;
  if (a == START || a == RESTART)
    access |= SERVICE_START;
  if (a == STOP || a == RESTART)
    access |= SERVICE_STOP;
  Service h(OpenServiceW(scm.get(), wname.c_str(), access), CloseServiceHandle);
  if (!h)
    return "denied";
  auto check = servicesImpl(startup, true);
  if (!check.contains(r.key()) || !check.at(r.key()).labels().contains("identity") ||
      check.at(r.key()).labels().at("identity") != r.labels().at("identity") ||
      !ranges::equal(check.at(r.key()).allowed(), r.allowed()))
    return "changed";
  if (startup) {
    if (!ChangeServiceConfigW(h.get(), SERVICE_NO_CHANGE,
                              a == ENABLE ? SERVICE_AUTO_START : SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
                              nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr))
      return "failed";
    return servicesImpl(true, true).at(r.key()).labels().at("status") ==
                   string(a == ENABLE ? "enabled" : "disabled")
               ? "ok"
               : "unknown";
  }
  SERVICE_STATUS status{};
  auto wait = [&](DWORD desired) {
    for (int n = 0; n < 40; n++) {
      this_thread::sleep_for(100ms);
      if (QueryServiceStatus(h.get(), &status) && status.dwCurrentState == desired)
        return true;
    }
    return false;
  };
  if (a == STOP || a == RESTART) {
    if (!ControlService(h.get(), SERVICE_CONTROL_STOP, &status))
      return "failed";
    if (!wait(SERVICE_STOPPED))
      return "unknown";
    if (a == STOP)
      return "ok";
  }
  if ((a == START || a == RESTART) && StartServiceW(h.get(), 0, nullptr))
    return wait(SERVICE_RUNNING) ? "ok" : "unknown";
  return "failed";
}
} // namespace agent
