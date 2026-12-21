#pragma once
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace panel {

// Compact self-contained JSON value used by the panel API and stored settings.
// Using std::variant shrinks every node from ~128 bytes to <= 48 bytes.
class Json {
public:
  enum class T { Null, Bool, Int, Double, String, Array, Object };
  using Array = std::vector<Json>;
  using Object = std::map<std::string, Json>;

private:
  using ObjectPtr = std::unique_ptr<Object>;
  using Storage = std::variant<std::monostate, bool, int64_t, double, std::string, Array, ObjectPtr>;
  Storage v_{};

  static const Json &nullValue() {
    static const Json n;
    return n;
  }
  static const Array &emptyArray() {
    static const Array a;
    return a;
  }
  static const Object &emptyObject() {
    static const Object o;
    return o;
  }

public:
  Json() = default;
  Json(std::nullptr_t) : v_(std::monostate{}) {}
  Json(bool v) : v_(v) {}
  Json(int v) : v_(int64_t(v)) {}
  Json(long v) : v_(int64_t(v)) {}
  Json(long long v) : v_(int64_t(v)) {}
  Json(unsigned v) : v_(int64_t(v)) {}
  Json(unsigned long v) : v_(static_cast<int64_t>(v)) {}
  Json(unsigned long long v) : v_(static_cast<int64_t>(v)) {}
  Json(double v) : v_(v) {}
  Json(float v) : v_(double(v)) {}
  Json(const char *v) : v_(std::string(v ? v : "")) {}
  Json(const std::string &v) : v_(v) {}
  Json(std::string &&v) : v_(std::move(v)) {}

  Json(const Json &other) {
    if (const auto *op = std::get_if<ObjectPtr>(&other.v_)) {
      v_ = *op ? std::make_unique<Object>(**op) : std::make_unique<Object>();
    } else if (std::holds_alternative<std::monostate>(other.v_)) {
      v_.emplace<std::monostate>();
    } else if (const auto *b = std::get_if<bool>(&other.v_)) {
      v_.emplace<bool>(*b);
    } else if (const auto *i = std::get_if<int64_t>(&other.v_)) {
      v_.emplace<int64_t>(*i);
    } else if (const auto *d = std::get_if<double>(&other.v_)) {
      v_.emplace<double>(*d);
    } else if (const auto *s = std::get_if<std::string>(&other.v_)) {
      v_.emplace<std::string>(*s);
    } else if (const auto *a = std::get_if<Array>(&other.v_)) {
      v_.emplace<Array>(*a);
    }
  }
  Json &operator=(const Json &other) {
    if (this != &other) {
      Json copy(other);
      v_ = std::move(copy.v_);
    }
    return *this;
  }
  Json(Json &&) noexcept = default;
  Json &operator=(Json &&) noexcept = default;
  ~Json() = default;

  static Json array() {
    Json j;
    j.v_.emplace<Array>();
    return j;
  }
  static Json object() {
    Json j;
    j.v_.emplace<ObjectPtr>(std::make_unique<Object>());
    return j;
  }
  static Json array(std::initializer_list<Json> items) {
    Json j;
    j.v_.emplace<Array>(items.begin(), items.end());
    return j;
  }

  T type() const { return static_cast<T>(v_.index()); }
  bool isNull() const { return std::holds_alternative<std::monostate>(v_); }
  bool isBool() const { return std::holds_alternative<bool>(v_); }
  bool isString() const { return std::holds_alternative<std::string>(v_); }
  bool isArray() const { return std::holds_alternative<Array>(v_); }
  bool isObject() const { return std::holds_alternative<ObjectPtr>(v_); }
  bool isNumber() const { return std::holds_alternative<int64_t>(v_) || std::holds_alternative<double>(v_); }
  bool isInt() const { return std::holds_alternative<int64_t>(v_); }

  bool asBool(bool def = false) const {
    if (const auto *b = std::get_if<bool>(&v_)) return *b;
    if (const auto *i = std::get_if<int64_t>(&v_)) return *i != 0;
    return def;
  }
  int64_t asInt(int64_t def = 0) const {
    if (const auto *i = std::get_if<int64_t>(&v_)) return *i;
    if (const auto *d = std::get_if<double>(&v_)) {
      if (!std::isfinite(*d)) return def;
      if (*d >= 9.2233720368547758e18) return INT64_MAX;
      if (*d <= -9.2233720368547758e18) return INT64_MIN;
      return static_cast<int64_t>(*d);
    }
    if (const auto *s = std::get_if<std::string>(&v_)) {
      char *end = nullptr;
      long long v = std::strtoll(s->c_str(), &end, 10);
      if (end && *end == '\0' && !s->empty()) return v;
    }
    if (const auto *b = std::get_if<bool>(&v_)) return *b ? 1 : 0;
    return def;
  }
  double asDouble(double def = 0) const {
    if (const auto *d = std::get_if<double>(&v_)) return *d;
    if (const auto *i = std::get_if<int64_t>(&v_)) return static_cast<double>(*i);
    if (const auto *s = std::get_if<std::string>(&v_)) {
      char *end = nullptr;
      double v = std::strtod(s->c_str(), &end);
      if (end && *end == '\0' && !s->empty()) return v;
    }
    return def;
  }
  const std::string &asString() const {
    static const std::string empty;
    if (const auto *s = std::get_if<std::string>(&v_)) return *s;
    return empty;
  }
  std::string str(const std::string &def = "") const {
    if (const auto *s = std::get_if<std::string>(&v_)) return *s;
    return def;
  }

  Array &arr() {
    if (auto *a = std::get_if<Array>(&v_)) return *a;
    return v_.emplace<Array>();
  }
  const Array &arr() const {
    if (const auto *a = std::get_if<Array>(&v_)) return *a;
    return emptyArray();
  }
  Object &obj() {
    if (auto *op = std::get_if<ObjectPtr>(&v_)) {
      if (!*op) *op = std::make_unique<Object>();
      return **op;
    }
    return *v_.emplace<ObjectPtr>(std::make_unique<Object>());
  }
  const Object &obj() const {
    if (const auto *op = std::get_if<ObjectPtr>(&v_); op && *op) return **op;
    return emptyObject();
  }

  Json &operator[](const std::string &key) { return obj()[key]; }
  Json &operator[](const char *key) { return obj()[std::string(key)]; }
  Json &operator[](size_t index) { return arr()[index]; }
  const Json &at(const std::string &key) const {
    const auto *op = std::get_if<ObjectPtr>(&v_);
    if (!op || !*op) return nullValue();
    auto it = (*op)->find(key);
    return it == (*op)->end() ? nullValue() : it->second;
  }
  const Json &at(const char *key) const { return at(std::string(key)); }
  bool contains(const std::string &key) const {
    const auto *op = std::get_if<ObjectPtr>(&v_);
    return op && *op && (*op)->find(key) != (*op)->end();
  }
  void erase(const std::string &key) {
    if (auto *op = std::get_if<ObjectPtr>(&v_); op && *op) (*op)->erase(key);
  }
  void push(Json v) { arr().push_back(std::move(v)); }
  size_t size() const {
    if (const auto *a = std::get_if<Array>(&v_)) return a->size();
    if (const auto *op = std::get_if<ObjectPtr>(&v_); op && *op) return (*op)->size();
    return 0;
  }

  static void appendEscaped(std::string &out, const std::string &s) {
    size_t runStart = 0;
    const size_t n = s.size();
    for (size_t i = 0; i < n; ++i) {
      unsigned char c = static_cast<unsigned char>(s[i]);
      const char *esc = nullptr;
      switch (c) {
      case '"': esc = "\\\""; break;
      case '\\': esc = "\\\\"; break;
      case '\n': esc = "\\n"; break;
      case '\r': esc = "\\r"; break;
      case '\t': esc = "\\t"; break;
      case '\b': esc = "\\b"; break;
      case '\f': esc = "\\f"; break;
      default:
        if (c < 0x20) {
          if (i > runStart) out.append(s, runStart, i - runStart);
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
          runStart = i + 1;
        }
        continue;
      }
      if (i > runStart) out.append(s, runStart, i - runStart);
      out += esc;
      runStart = i + 1;
    }
    if (runStart < n) out.append(s, runStart, n - runStart);
  }

  static std::string escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    appendEscaped(out, s);
    return out;
  }

  void dumpTo(std::string &out) const {
    switch (type()) {
    case T::Null: out += "null"; break;
    case T::Bool: out += std::get<bool>(v_) ? "true" : "false"; break;
    case T::Int: {
      char buf[32];
      auto [ptr, ec] = std::to_chars(buf, buf + sizeof buf, std::get<int64_t>(v_));
      if (ec == std::errc{}) out.append(buf, size_t(ptr - buf));
      else out += std::to_string(std::get<int64_t>(v_));
      break;
    }
    case T::Double: {
      double d = std::get<double>(v_);
      if (!std::isfinite(d)) {
        out += "null";
      } else {
        char buf[40];
        std::snprintf(buf, sizeof buf, "%.12g", d);
        out += buf;
      }
      break;
    }
    case T::String:
      out.push_back('"');
      appendEscaped(out, std::get<std::string>(v_));
      out.push_back('"');
      break;
    case T::Array: {
      const auto &a = std::get<Array>(v_);
      out.push_back('[');
      bool first = true;
      for (const auto &v : a) {
        if (!first) out.push_back(',');
        first = false;
        v.dumpTo(out);
      }
      out.push_back(']');
      break;
    }
    case T::Object: {
      const auto &op = std::get<ObjectPtr>(v_);
      out.push_back('{');
      if (op) {
        bool first = true;
        for (const auto &[k, v] : *op) {
          if (!first) out.push_back(',');
          first = false;
          out.push_back('"');
          appendEscaped(out, k);
          out += "\":";
          v.dumpTo(out);
        }
      }
      out.push_back('}');
      break;
    }
    }
  }
  std::string dump() const {
    std::string out;
    if (isArray()) out.reserve(size() * 24 + 16);
    else if (isObject()) out.reserve(size() * 32 + 16);
    else if (isString()) out.reserve(std::get<std::string>(v_).size() + 4);
    dumpTo(out);
    return out;
  }

private:
  struct Parser {
    const std::string &s;
    size_t p = 0;
    size_t depth = 0;
    void ws() {
      while (p < s.size() && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) ++p;
    }
    [[noreturn]] void fail() { throw std::runtime_error("invalid JSON input"); }
    static void utf8(std::string &out, unsigned cp) {
      if (cp < 0x80) {
        out.push_back(char(cp));
      } else if (cp < 0x800) {
        out.push_back(char(0xC0 | (cp >> 6)));
        out.push_back(char(0x80 | (cp & 0x3F)));
      } else if (cp < 0x10000) {
        out.push_back(char(0xE0 | (cp >> 12)));
        out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(char(0x80 | (cp & 0x3F)));
      } else {
        out.push_back(char(0xF0 | (cp >> 18)));
        out.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(char(0x80 | (cp & 0x3F)));
      }
    }
    unsigned hex4() {
      if (p + 4 > s.size()) fail();
      unsigned v = 0;
      for (int i = 0; i < 4; ++i) {
        char c = s[p++];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= unsigned(c - '0');
        else if (c >= 'a' && c <= 'f') v |= unsigned(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= unsigned(c - 'A' + 10);
        else fail();
      }
      return v;
    }
    std::string string() {
      if (p >= s.size() || s[p] != '"') fail();
      ++p;
      std::string out;
      while (p < s.size()) {
        char c = s[p++];
        if (c == '"') return out;
        if (c == '\\') {
          if (p >= s.size()) fail();
          char e = s[p++];
          switch (e) {
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'u': {
            unsigned cp = hex4();
            if (cp >= 0xD800 && cp <= 0xDBFF && p + 6 <= s.size() && s[p] == '\\' && s[p + 1] == 'u') {
              p += 2;
              unsigned lo = hex4();
              if (lo < 0xDC00 || lo > 0xDFFF) fail();
              cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            } else if (cp >= 0xD800 && cp <= 0xDFFF) {
              fail();
            }
            utf8(out, cp);
            break;
          }
          default: fail();
          }
        } else {
          if (static_cast<unsigned char>(c) < 0x20) fail();
          out.push_back(c);
        }
      }
      fail();
    }
    Json value() {
      ws();
      if (p >= s.size()) fail();
      if (++depth > 128) fail();
      struct DepthGuard {
        size_t &d;
        ~DepthGuard() { --d; }
      } guard{depth};
      char c = s[p];
      if (c == '{') {
        ++p;
        Json o = object();
        ws();
        if (p < s.size() && s[p] == '}') { ++p; return o; }
        while (true) {
          ws();
          std::string k = string();
          ws();
          if (p >= s.size() || s[p] != ':') fail();
          ++p;
          o.obj()[std::move(k)] = value();
          ws();
          if (p >= s.size()) fail();
          if (s[p] == ',') { ++p; continue; }
          if (s[p] == '}') { ++p; return o; }
          fail();
        }
      }
      if (c == '[') {
        ++p;
        Json a = array();
        ws();
        if (p < s.size() && s[p] == ']') { ++p; return a; }
        while (true) {
          a.push(value());
          ws();
          if (p >= s.size()) fail();
          if (s[p] == ',') { ++p; continue; }
          if (s[p] == ']') { ++p; return a; }
          fail();
        }
      }
      if (c == '"') return Json(string());
      if (s.compare(p, 4, "true") == 0) { p += 4; return Json(true); }
      if (s.compare(p, 5, "false") == 0) { p += 5; return Json(false); }
      if (s.compare(p, 4, "null") == 0) { p += 4; return Json(); }
      auto digit = [&](size_t i) { return i < s.size() && s[i] >= '0' && s[i] <= '9'; };
      size_t start = p;
      if (p < s.size() && s[p] == '-') ++p;
      if (!digit(p)) fail();
      if (s[p] == '0') {
        ++p;
        if (digit(p)) fail();
      } else {
        while (digit(p)) ++p;
      }
      bool isDouble = false;
      if (p < s.size() && s[p] == '.') {
        isDouble = true;
        ++p;
        if (!digit(p)) fail();
        while (digit(p)) ++p;
      }
      if (p < s.size() && (s[p] == 'e' || s[p] == 'E')) {
        isDouble = true;
        ++p;
        if (p < s.size() && (s[p] == '+' || s[p] == '-')) ++p;
        if (!digit(p)) fail();
        while (digit(p)) ++p;
      }
      std::string num = s.substr(start, p - start);
      if (!isDouble) {
        errno = 0;
        char *endp = nullptr;
        long long iv = std::strtoll(num.c_str(), &endp, 10);
        if (errno == 0 && endp && *endp == '\0') return Json(iv);
      }
      errno = 0;
      char *endp = nullptr;
      double dv = std::strtod(num.c_str(), &endp);
      if (errno == ERANGE || !std::isfinite(dv) || !endp || *endp != '\0') fail();
      return Json(dv);
    }
  };

public:
  static Json parse(const std::string &text) {
    Parser parser{text};
    Json v = parser.value();
    parser.ws();
    if (parser.p != text.size()) throw std::runtime_error("invalid JSON input");
    return v;
  }
  static Json parseOr(const std::string &text, Json fallback) {
    try {
      if (text.empty()) return fallback;
      return parse(text);
    } catch (...) {
      return fallback;
    }
  }
};

static_assert(sizeof(Json) <= 48, "Json value should stay compact");

} // namespace panel
