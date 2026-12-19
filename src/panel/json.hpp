#pragma once
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace panel {

// Minimal self-contained JSON value used by the panel API and stored settings.
class Json {
public:
  enum class T { Null, Bool, Int, Double, String, Array, Object };
  using Array = std::vector<Json>;
  using Object = std::map<std::string, Json>;

private:
  T t_ = T::Null;
  bool b_ = false;
  int64_t i_ = 0;
  double d_ = 0;
  std::string s_;
  Array a_;
  Object o_;

  static const Json &nullValue() {
    static const Json n;
    return n;
  }

public:
  Json() = default;
  Json(std::nullptr_t) {}
  Json(bool v) : t_(T::Bool), b_(v) {}
  Json(int v) : t_(T::Int), i_(v) {}
  Json(long v) : t_(T::Int), i_(v) {}
  Json(long long v) : t_(T::Int), i_(v) {}
  Json(unsigned v) : t_(T::Int), i_(v) {}
  Json(unsigned long v) : t_(T::Int), i_(static_cast<int64_t>(v)) {}
  Json(unsigned long long v) : t_(T::Int), i_(static_cast<int64_t>(v)) {}
  Json(double v) : t_(T::Double), d_(v) {}
  Json(float v) : t_(T::Double), d_(double(v)) {}
  Json(const char *v) : t_(T::String), s_(v ? v : "") {}
  Json(const std::string &v) : t_(T::String), s_(v) {}
  Json(std::string &&v) : t_(T::String), s_(std::move(v)) {}

  static Json array() {
    Json j;
    j.t_ = T::Array;
    return j;
  }
  static Json object() {
    Json j;
    j.t_ = T::Object;
    return j;
  }
  static Json array(std::initializer_list<Json> items) {
    Json j = array();
    j.a_.assign(items.begin(), items.end());
    return j;
  }

  T type() const { return t_; }
  bool isNull() const { return t_ == T::Null; }
  bool isBool() const { return t_ == T::Bool; }
  bool isString() const { return t_ == T::String; }
  bool isArray() const { return t_ == T::Array; }
  bool isObject() const { return t_ == T::Object; }
  bool isNumber() const { return t_ == T::Int || t_ == T::Double; }
  bool isInt() const { return t_ == T::Int; }

  bool asBool(bool def = false) const {
    if (t_ == T::Bool) return b_;
    if (t_ == T::Int) return i_ != 0;
    return def;
  }
  int64_t asInt(int64_t def = 0) const {
    if (t_ == T::Int) return i_;
    if (t_ == T::Double) {
      if (!std::isfinite(d_)) return def;
      if (d_ >= 9.2233720368547758e18) return INT64_MAX;
      if (d_ <= -9.2233720368547758e18) return INT64_MIN;
      return static_cast<int64_t>(d_);
    }
    if (t_ == T::String) {
      char *end = nullptr;
      long long v = std::strtoll(s_.c_str(), &end, 10);
      if (end && *end == '\0' && !s_.empty()) return v;
    }
    if (t_ == T::Bool) return b_ ? 1 : 0;
    return def;
  }
  double asDouble(double def = 0) const {
    if (t_ == T::Double) return d_;
    if (t_ == T::Int) return static_cast<double>(i_);
    if (t_ == T::String) {
      char *end = nullptr;
      double v = std::strtod(s_.c_str(), &end);
      if (end && *end == '\0' && !s_.empty()) return v;
    }
    return def;
  }
  const std::string &asString() const {
    static const std::string empty;
    return t_ == T::String ? s_ : empty;
  }
  std::string str(const std::string &def = "") const {
    return t_ == T::String ? s_ : def;
  }

  Array &arr() {
    if (t_ != T::Array) {
      t_ = T::Array;
      a_.clear();
    }
    return a_;
  }
  const Array &arr() const { return a_; }
  Object &obj() {
    if (t_ != T::Object) {
      t_ = T::Object;
      o_.clear();
    }
    return o_;
  }
  const Object &obj() const { return o_; }

  Json &operator[](const std::string &key) { return obj()[key]; }
  Json &operator[](const char *key) { return obj()[std::string(key)]; }
  Json &operator[](size_t index) { return arr()[index]; }
  const Json &at(const std::string &key) const {
    if (t_ != T::Object) return nullValue();
    auto it = o_.find(key);
    return it == o_.end() ? nullValue() : it->second;
  }
  const Json &at(const char *key) const { return at(std::string(key)); }
  bool contains(const std::string &key) const {
    return t_ == T::Object && o_.find(key) != o_.end();
  }
  void erase(const std::string &key) {
    if (t_ == T::Object) o_.erase(key);
  }
  void push(Json v) { arr().push_back(std::move(v)); }
  size_t size() const {
    if (t_ == T::Array) return a_.size();
    if (t_ == T::Object) return o_.size();
    return 0;
  }

  static std::string escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
      switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
      }
    }
    return out;
  }

  void dumpTo(std::string &out) const {
    switch (t_) {
    case T::Null: out += "null"; break;
    case T::Bool: out += b_ ? "true" : "false"; break;
    case T::Int: out += std::to_string(i_); break;
    case T::Double: {
      if (!std::isfinite(d_)) {
        out += "null";
      } else {
        char buf[40];
        std::snprintf(buf, sizeof buf, "%.12g", d_);
        out += buf;
      }
      break;
    }
    case T::String: out += '"'; out += escape(s_); out += '"'; break;
    case T::Array: {
      out += '[';
      bool first = true;
      for (const auto &v : a_) {
        if (!first) out += ',';
        first = false;
        v.dumpTo(out);
      }
      out += ']';
      break;
    }
    case T::Object: {
      out += '{';
      bool first = true;
      for (const auto &[k, v] : o_) {
        if (!first) out += ',';
        first = false;
        out += '"';
        out += escape(k);
        out += "\":";
        v.dumpTo(out);
      }
      out += '}';
      break;
    }
    }
  }
  std::string dump() const {
    std::string out;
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
              if (lo < 0xDC00 || lo > 0xDFFF) fail(); // unpaired high surrogate
              cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            } else if (cp >= 0xD800 && cp <= 0xDFFF) {
              fail(); // lone surrogate cannot be encoded as UTF-8
            }
            utf8(out, cp);
            break;
          }
          default: fail();
          }
        } else {
          if (static_cast<unsigned char>(c) < 0x20) fail(); // raw control characters are not allowed in JSON strings
          out.push_back(c);
        }
      }
      fail();
    }
    Json value() {
      ws();
      if (p >= s.size()) fail();
      if (++depth > 128) fail(); // bound recursion so hostile input cannot smash the stack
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
          o.obj()[k] = value();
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
      // Strict JSON number grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
      auto digit = [&](size_t i) { return i < s.size() && s[i] >= '0' && s[i] <= '9'; };
      size_t start = p;
      if (p < s.size() && s[p] == '-') ++p;
      if (!digit(p)) fail();
      if (s[p] == '0') {
        ++p;
        if (digit(p)) fail(); // leading zeros are not allowed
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

} // namespace panel