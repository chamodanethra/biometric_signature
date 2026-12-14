#include "biometric_signature_plugin.h"

#include <objbase.h>
#include <windows.h>



// C++/WinRT Windows Hello APIs
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Credentials.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Streams.h>

#include <flutter/plugin_registrar_windows.h>

#include <any>
#include <array>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <variant>
#include <vector>


// Base64 encoding utility and Registry APIs
#include <wincrypt.h>
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

namespace biometric_signature {

namespace {

// Default key name for Windows Hello credential
const std::wstring kDefaultKeyName = L"BiometricSignatureKey";

// Windows Hello can't enumerate keys, so every named alias with a key is
// recorded in the app's local settings (or HKCU Registry for unpackaged apps)
// as a marker. The default key gets no marker: it is always checked directly.
// Releases before 13.3.0 also recorded the default key, as "__default__",
// which collided with a named alias of that name. Such a marker is now read
// as the named alias "__default__", whose key won't exist if the marker was
// written for the default key, so it is harmless.
const std::wstring kAliasMarkerPrefix = L"BiometricSignatureAlias::";

constexpr size_t kMaxKeyAliasUtf8Bytes = 128;

constexpr wchar_t kRegistryAliasesSubkeyPrefix[] =
    L"Software\\VisionFlutter\\BiometricSignature\\Apps\\";
constexpr wchar_t kRegistryAliasesSubkeySuffix[] = L"\\Aliases";

bool Utf8ToWide(const std::string& utf8, std::wstring* out) {
  if (out == nullptr) {
    return false;
  }
  out->clear();
  if (utf8.empty()) {
    return false;
  }
  if (utf8.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) {
    return false;
  }

  const int utf8_len = static_cast<int>(utf8.size());
  const int wide_len = MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), utf8_len, nullptr, 0);
  if (wide_len <= 0) {
    return false;
  }

  std::wstring wide_str(static_cast<size_t>(wide_len), L'\0');
  const int converted = MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), utf8_len, &wide_str[0],
      wide_len);
  if (converted <= 0) {
    return false;
  }
  wide_str.resize(static_cast<size_t>(converted));
  *out = std::move(wide_str);
  return true;
}

bool WideToUtf8(const std::wstring& wide, std::string* out) {
  if (out == nullptr) {
    return false;
  }
  out->clear();
  if (wide.empty()) {
    return true;
  }
  if (wide.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) {
    return false;
  }

  const int wide_len = static_cast<int>(wide.size());
  const int utf8_len = WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), wide_len, nullptr, 0, nullptr,
      nullptr);
  if (utf8_len <= 0) {
    return false;
  }

  std::string utf8_str(static_cast<size_t>(utf8_len), '\0');
  const int converted = WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), wide_len, &utf8_str[0],
      utf8_len, nullptr, nullptr);
  if (converted <= 0) {
    return false;
  }
  utf8_str.resize(static_cast<size_t>(converted));
  *out = std::move(utf8_str);
  return true;
}

std::string FormatWinrtError(const winrt::hresult_error& err,
                             const std::string& fallback_prefix) {
  std::string message;
  const std::wstring wide_msg(err.message().c_str());
  if (WideToUtf8(wide_msg, &message) && !message.empty()) {
    return message;
  }
  std::ostringstream oss;
  oss << fallback_prefix << " (0x" << std::hex << std::uppercase
      << static_cast<uint32_t>(static_cast<int32_t>(err.code())) << ")";
  return oss.str();
}

bool ValidateKeyAlias(const std::string* key_alias, std::string* error_out) {
  if (error_out != nullptr) {
    error_out->clear();
  }
  if (key_alias == nullptr) {
    return true;
  }
  if (key_alias->empty()) {
    if (error_out != nullptr) {
      *error_out = "keyAlias must not be empty; pass null for the default alias";
    }
    return false;
  }
  if (key_alias->find('\0') != std::string::npos) {
    if (error_out != nullptr) {
      *error_out = "keyAlias must not contain NUL characters";
    }
    return false;
  }
  if (key_alias->size() > kMaxKeyAliasUtf8Bytes) {
    if (error_out != nullptr) {
      *error_out = "keyAlias must be at most 128 UTF-8 bytes";
    }
    return false;
  }
  std::wstring unused;
  if (!Utf8ToWide(*key_alias, &unused)) {
    if (error_out != nullptr) {
      *error_out = "keyAlias must be valid UTF-8";
    }
    return false;
  }
  return true;
}

// Compute the Windows Hello key name from an optional validated alias.
std::optional<std::wstring> KeyNameForAlias(const std::string* key_alias) {
  if (key_alias == nullptr) {
    return kDefaultKeyName;
  }
  if (!ValidateKeyAlias(key_alias, nullptr)) {
    return std::nullopt;
  }
  std::wstring wide_alias;
  if (!Utf8ToWide(*key_alias, &wide_alias)) {
    return std::nullopt;
  }
  return L"BiometricSignatureKey_" + wide_alias;
}

// The marker of a named alias; none for the default (null) alias.
std::optional<std::wstring> AliasMarkerFor(const std::string* key_alias) {
  if (key_alias == nullptr || !ValidateKeyAlias(key_alias, nullptr)) {
    return std::nullopt;
  }
  std::wstring wide_alias;
  if (!Utf8ToWide(*key_alias, &wide_alias)) {
    return std::nullopt;
  }
  return wide_alias;
}

// The key name of the named alias a marker stands for.
std::wstring KeyNameFromAliasMarker(const std::wstring& marker) {
  return L"BiometricSignatureKey_" + marker;
}

// The named alias a marker stands for.
std::optional<std::string> AliasFromMarker(const std::wstring& marker) {
  if (marker.empty()) {
    return std::nullopt;
  }
  std::string alias;
  if (!WideToUtf8(marker, &alias) || alias.empty()) {
    return std::nullopt;
  }
  return alias;
}

class ScopedRegKey {
 public:
  ScopedRegKey() = default;
  ~ScopedRegKey() { Reset(); }

  ScopedRegKey(const ScopedRegKey&) = delete;
  ScopedRegKey& operator=(const ScopedRegKey&) = delete;

  HKEY get() const { return key_; }
  HKEY* out_ptr() {
    Reset();
    return &key_;
  }
  explicit operator bool() const { return key_ != nullptr; }

  void Reset(HKEY new_key = nullptr) {
    if (key_ != nullptr) {
      RegCloseKey(key_);
    }
    key_ = new_key;
  }

 private:
  HKEY key_ = nullptr;
};

inline uint32_t Rotr32(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32U - n));
}

std::string Sha256Hex(const std::string& input) {
  static constexpr std::array<uint32_t, 64> kRoundConstants = {
      0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU,
      0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U,
      0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U,
      0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
      0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U,
      0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
      0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
      0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
      0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U,
      0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U, 0x1e376c08U,
      0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU,
      0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
      0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
  std::array<uint32_t, 8> state = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U,
                                   0xa54ff53aU, 0x510e527fU, 0x9b05688cU,
                                   0x1f83d9abU, 0x5be0cd19U};
  std::vector<uint8_t> padded(input.begin(), input.end());
  const uint64_t bit_len = static_cast<uint64_t>(input.size()) * 8ULL;
  padded.push_back(0x80U);
  while ((padded.size() % 64U) != 56U) {
    padded.push_back(0x00U);
  }
  for (int shift = 56; shift >= 0; shift -= 8) {
    padded.push_back(static_cast<uint8_t>((bit_len >> shift) & 0xFFULL));
  }
  for (size_t offset = 0; offset < padded.size(); offset += 64U) {
    std::array<uint32_t, 64> w{};
    for (size_t i = 0; i < 16U; ++i) {
      const size_t base = offset + (i * 4U);
      w[i] = (static_cast<uint32_t>(padded[base]) << 24U) |
             (static_cast<uint32_t>(padded[base + 1U]) << 16U) |
             (static_cast<uint32_t>(padded[base + 2U]) << 8U) |
             static_cast<uint32_t>(padded[base + 3U]);
    }
    for (size_t i = 16U; i < 64U; ++i) {
      const uint32_t s0 =
          Rotr32(w[i - 15U], 7U) ^ Rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
      const uint32_t s1 =
          Rotr32(w[i - 2U], 17U) ^ Rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
      w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (size_t i = 0; i < 64U; ++i) {
      const uint32_t s1 = Rotr32(e, 6U) ^ Rotr32(e, 11U) ^ Rotr32(e, 25U);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = h + s1 + ch + kRoundConstants[i] + w[i];
      const uint32_t s0 = Rotr32(a, 2U) ^ Rotr32(a, 13U) ^ Rotr32(a, 22U);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = s0 + maj;
      h = g; g = f; f = e; e = d + temp1;
      d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
  }
  static constexpr char kHexDigits[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(64U);
  for (uint32_t word : state) {
    for (int shift = 28; shift >= 0; shift -= 4) {
      hex.push_back(kHexDigits[(word >> shift) & 0xFU]);
    }
  }
  return hex;
}

std::wstring GetExecutablePath() {
  std::wstring buffer(MAX_PATH, L'\0');
  for (;;) {
    const DWORD copied = GetModuleFileNameW(
        nullptr, &buffer[0], static_cast<DWORD>(buffer.size()));
    if (copied == 0) {
      return std::wstring();
    }
    if (copied < buffer.size()) {
      buffer.resize(copied);
      return buffer;
    }
    if (buffer.size() >= 32768U) {
      return std::wstring();
    }
    buffer.resize(buffer.size() * 2U);
  }
}

std::wstring ToLowerInvariant(const std::wstring& input) {
  if (input.empty() ||
      input.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) {
    return input;
  }
  const int in_len = static_cast<int>(input.size());
  const int out_len = LCMapStringEx(
      LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, input.data(), in_len, nullptr, 0,
      nullptr, nullptr, 0);
  if (out_len > 0) {
    std::wstring lowered(static_cast<size_t>(out_len), L'\0');
    if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, input.data(),
                      in_len, &lowered[0], out_len, nullptr, nullptr, 0) > 0) {
      return lowered;
    }
  }
  std::wstring fallback = input;
  for (wchar_t& ch : fallback) {
    if (ch >= L'A' && ch <= L'Z') {
      ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
  }
  return fallback;
}

std::wstring RegistryAliasSubkeyPath() {
  std::string utf8_path;
  const std::wstring exe_path = ToLowerInvariant(GetExecutablePath());
  if (exe_path.empty() || !WideToUtf8(exe_path, &utf8_path) ||
      utf8_path.empty()) {
    utf8_path = "unknown_executable";
  }
  const std::string hash_hex = Sha256Hex(utf8_path);
  std::wstring wide_hash;
  if (!Utf8ToWide(hash_hex, &wide_hash)) {
    wide_hash = L"fallback";
  }
  return std::wstring(kRegistryAliasesSubkeyPrefix) + wide_hash +
         kRegistryAliasesSubkeySuffix;
}

bool HasPackageIdentity() {
  constexpr LONG kAppModelErrorNoPackage = 15700L;
  using GetCurrentPackageFullNameFn = LONG(WINAPI*)(UINT32*, PWSTR);

  HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
  if (kernel32 == nullptr) {
    return false;
  }

  auto get_package_full_name = reinterpret_cast<GetCurrentPackageFullNameFn>(
      GetProcAddress(kernel32, "GetCurrentPackageFullName"));
  if (get_package_full_name == nullptr) {
    return false;
  }

  UINT32 length = 0;
  const LONG rc = get_package_full_name(&length, nullptr);
  if (rc == kAppModelErrorNoPackage) {
    return false;
  }
  return rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_SUCCESS;
}

void RegistryTrackAliasMarker(const std::wstring& marker) {
  if (marker.empty()) {
    return;
  }
  const std::wstring subkey = RegistryAliasSubkeyPath();
  ScopedRegKey key;
  const LONG rc = RegCreateKeyExW(
      HKEY_CURRENT_USER, subkey.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
      KEY_SET_VALUE, nullptr, key.out_ptr(), nullptr);
  if (rc != ERROR_SUCCESS || !key) {
    return;
  }
  const DWORD marker_value = 1U;
  RegSetValueExW(key.get(), marker.c_str(), 0, REG_DWORD,
                 reinterpret_cast<const BYTE*>(&marker_value),
                 static_cast<DWORD>(sizeof(marker_value)));
}

void RegistryUntrackAliasMarker(const std::wstring& marker) {
  if (marker.empty()) {
    return;
  }
  const std::wstring subkey = RegistryAliasSubkeyPath();
  ScopedRegKey key;
  const LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0,
                                KEY_SET_VALUE, key.out_ptr());
  if (rc != ERROR_SUCCESS || !key) {
    return;
  }
  RegDeleteValueW(key.get(), marker.c_str());
}

std::vector<std::wstring> RegistryTrackedAliasMarkers() {
  std::set<std::wstring> markers;
  const std::wstring subkey = RegistryAliasSubkeyPath();
  ScopedRegKey key;
  const LONG open_rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0,
                                     KEY_QUERY_VALUE, key.out_ptr());
  if (open_rc != ERROR_SUCCESS || !key) {
    return {};
  }

  DWORD value_count = 0;
  DWORD max_value_name_len = 0;
  if (RegQueryInfoKeyW(key.get(), nullptr, nullptr, nullptr, nullptr, nullptr,
                       nullptr, &value_count, &max_value_name_len, nullptr,
                       nullptr, nullptr) != ERROR_SUCCESS ||
      value_count == 0) {
    return {};
  }

  const DWORD buf_cap = max_value_name_len + 1U;
  std::vector<wchar_t> name_buf(static_cast<size_t>(buf_cap));
  for (DWORD i = 0; i < value_count; ++i) {
    DWORD name_len = buf_cap;
    DWORD value_type = 0;
    const LONG enum_rc =
        RegEnumValueW(key.get(), i, name_buf.data(), &name_len, nullptr,
                      &value_type, nullptr, nullptr);
    if (enum_rc == ERROR_NO_MORE_ITEMS) {
      break;
    }
    if (enum_rc != ERROR_SUCCESS) {
      continue;
    }
    if (name_len > 0 && value_type == REG_DWORD) {
      markers.insert(
          std::wstring(name_buf.data(), static_cast<size_t>(name_len)));
    }
  }
  return std::vector<std::wstring>(markers.begin(), markers.end());
}

void TrackAliasMarker(const std::wstring& marker) {
  if (marker.empty()) {
    return;
  }
  try {
    if (HasPackageIdentity()) {
      try {
        auto values = winrt::Windows::Storage::ApplicationData::Current()
                          .LocalSettings()
                          .Values();
        values.Insert(winrt::hstring(kAliasMarkerPrefix + marker),
                      winrt::box_value(true));
        return;
      } catch (const winrt::hresult_error&) {
        RegistryTrackAliasMarker(marker);
        return;
      }
    }
    RegistryTrackAliasMarker(marker);
  } catch (...) {
  }
}

void UntrackAliasMarker(const std::wstring& marker) {
  if (marker.empty()) {
    return;
  }
  try {
    if (HasPackageIdentity()) {
      try {
        auto values = winrt::Windows::Storage::ApplicationData::Current()
                          .LocalSettings()
                          .Values();
        values.TryRemove(winrt::hstring(kAliasMarkerPrefix + marker));
        return;
      } catch (const winrt::hresult_error&) {
        RegistryUntrackAliasMarker(marker);
        return;
      }
    }
    RegistryUntrackAliasMarker(marker);
  } catch (...) {
  }
}

// Markers of every named alias that may have a key, sorted.
std::vector<std::wstring> TrackedAliasMarkers() {
  try {
    if (HasPackageIdentity()) {
      try {
        std::set<std::wstring> markers;
        auto values = winrt::Windows::Storage::ApplicationData::Current()
                          .LocalSettings()
                          .Values();
        for (auto const& entry : values) {
          std::wstring key(entry.Key().c_str());
          if (key.rfind(kAliasMarkerPrefix, 0) != 0) {
            continue;
          }
          std::wstring marker = key.substr(kAliasMarkerPrefix.size());
          if (!marker.empty()) {
            markers.insert(marker);
          }
        }
        return std::vector<std::wstring>(markers.begin(), markers.end());
      } catch (const winrt::hresult_error&) {
        return RegistryTrackedAliasMarkers();
      }
    }
    return RegistryTrackedAliasMarkers();
  } catch (...) {
    return {};
  }
}

// Base64 encode bytes
std::string Base64Encode(const std::vector<uint8_t> &data) {
  if (data.empty())
    return "";
  DWORD size = 0;
  CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                       CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr,
                       &size);
  std::string result(size, 0);
  CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                       CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &result[0],
                       &size);
  if (!result.empty() && result.back() == '\0') {
    result.pop_back();
  }
  return result;
}

// Hex encode bytes
std::string HexEncode(const std::vector<uint8_t> &data) {
  if (data.empty())
    return "";
  std::ostringstream oss;
  for (uint8_t byte : data) {
    oss << std::hex << std::setfill('0') << std::setw(2)
        << static_cast<int>(byte);
  }
  return oss.str();
}

// Format public key according to the requested format
std::string FormatPublicKey(const std::vector<uint8_t> &key_bytes,
                            KeyFormat key_format) {
  std::string base64_key = Base64Encode(key_bytes);

  switch (key_format) {
  case KeyFormat::kBase64:
  case KeyFormat::kRaw:
    return base64_key;
  case KeyFormat::kPem: {
    std::string pem = "-----BEGIN PUBLIC KEY-----\n";
    for (size_t i = 0; i < base64_key.length(); i += 64) {
      pem += base64_key.substr(i, 64) + "\n";
    }
    pem += "-----END PUBLIC KEY-----";
    return pem;
  }
  case KeyFormat::kHex:
    return HexEncode(key_bytes);
  default:
    return base64_key;
  }
}

// Format signature according to the requested format
std::string FormatSignature(const std::vector<uint8_t> &sig_bytes,
                            SignatureFormat sig_format) {
  switch (sig_format) {
  case SignatureFormat::kBase64:
  case SignatureFormat::kRaw:
    return Base64Encode(sig_bytes);
  case SignatureFormat::kHex:
    return HexEncode(sig_bytes);
  default:
    return Base64Encode(sig_bytes);
  }
}

// Convert IBuffer to vector
std::vector<uint8_t>
IBufferToVector(const winrt::Windows::Storage::Streams::IBuffer &buffer) {
  if (buffer == nullptr || buffer.Length() == 0) {
    return {};
  }
  auto reader =
      winrt::Windows::Storage::Streams::DataReader::FromBuffer(buffer);
  std::vector<uint8_t> data(buffer.Length());
  reader.ReadBytes(data);
  return data;
}

// Convert vector to IBuffer
winrt::Windows::Storage::Streams::IBuffer
VectorToIBuffer(const std::vector<uint8_t> &data) {
  auto writer = winrt::Windows::Storage::Streams::DataWriter();
  writer.WriteBytes(data);
  return writer.DetachBuffer();
}

// Whether `types`, a list of KeyType values as the codec decodes it, names
// `wanted`.
bool ContainsKeyType(const flutter::EncodableList &types, KeyType wanted) {
  for (const auto &value : types) {
    if (!std::holds_alternative<flutter::CustomEncodableValue>(value)) {
      continue;
    }
    const std::any &held = std::get<flutter::CustomEncodableValue>(value);
    const KeyType *type = std::any_cast<KeyType>(&held);
    if (type != nullptr && *type == wanted) {
      return true;
    }
  }
  return false;
}

} // namespace

// Static window handle to bring window to foreground before Windows Hello
// dialogs
static HWND g_window_handle = nullptr;

// Helper function to bring the Flutter window to the foreground
static void BringWindowToForeground() {
  if (g_window_handle != nullptr) {
    SetForegroundWindow(g_window_handle);
    SetFocus(g_window_handle);
  }
}

// static
void BiometricSignaturePlugin::RegisterWithRegistrar(
    flutter::PluginRegistrarWindows *registrar) {

  // Get the Flutter window handle for bringing it to foreground before Windows
  // Hello dialogs
  flutter::FlutterView *view = registrar->GetView();
  if (view != nullptr) {
    g_window_handle = view->GetNativeWindow();
  }

  auto plugin = std::make_unique<BiometricSignaturePlugin>();

  // Set up the Pigeon API
  BiometricSignatureApi::SetUp(registrar->messenger(), plugin.get());

  registrar->AddPlugin(std::move(plugin));
}

BiometricSignaturePlugin::BiometricSignaturePlugin() {}

BiometricSignaturePlugin::~BiometricSignaturePlugin() {}

void BiometricSignaturePlugin::BiometricAuthAvailable(
    const BiometricStrength* /*biometric_strength*/,
    std::function<void(ErrorOr<BiometricAvailability> reply)> result) {
  // The strength is Android-only: Windows Hello has no biometric classes.
  try {
    auto async_op = winrt::Windows::Security::Credentials::
        KeyCredentialManager::IsSupportedAsync();

    async_op.Completed([result](auto const& op, auto status) {
      BiometricAvailability response;
      try {
        if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
          const bool is_supported = op.GetResults();

          response.set_can_authenticate(is_supported);
          response.set_has_enrolled_biometrics(is_supported);

          flutter::EncodableList biometrics;
          if (is_supported) {
            biometrics.push_back(
                flutter::CustomEncodableValue(BiometricType::kFingerprint));
          }
          response.set_available_biometrics(biometrics);

          if (!is_supported) {
            response.set_reason("Windows Hello is not configured on this device");
          }
        } else {
          response.set_can_authenticate(false);
          response.set_has_enrolled_biometrics(false);
          response.set_available_biometrics(flutter::EncodableList());
          response.set_reason("Failed to check Windows Hello availability");
        }
      } catch (const winrt::hresult_error& err) {
        response = BiometricAvailability();
        response.set_can_authenticate(false);
        response.set_has_enrolled_biometrics(false);
        response.set_available_biometrics(flutter::EncodableList());
        response.set_reason(FormatWinrtError(
            err, "Failed to check Windows Hello availability"));
      } catch (const std::exception& ex) {
        response = BiometricAvailability();
        response.set_can_authenticate(false);
        response.set_has_enrolled_biometrics(false);
        response.set_available_biometrics(flutter::EncodableList());
        response.set_reason(ex.what());
      } catch (...) {
        response = BiometricAvailability();
        response.set_can_authenticate(false);
        response.set_has_enrolled_biometrics(false);
        response.set_available_biometrics(flutter::EncodableList());
        response.set_reason("Failed to check Windows Hello availability");
      }

      result(response);
    });
  } catch (const winrt::hresult_error& err) {
    BiometricAvailability response;
    response.set_can_authenticate(false);
    response.set_has_enrolled_biometrics(false);
    response.set_available_biometrics(flutter::EncodableList());
    response.set_reason(
        FormatWinrtError(err, "Failed to check Windows Hello availability"));
    result(response);
  } catch (const std::exception& ex) {
    BiometricAvailability response;
    response.set_can_authenticate(false);
    response.set_has_enrolled_biometrics(false);
    response.set_available_biometrics(flutter::EncodableList());
    response.set_reason(ex.what());
    result(response);
  } catch (...) {
    BiometricAvailability response;
    response.set_can_authenticate(false);
    response.set_has_enrolled_biometrics(false);
    response.set_available_biometrics(flutter::EncodableList());
    response.set_reason("Failed to check Windows Hello availability");
    result(response);
  }
}

void BiometricSignaturePlugin::CreateKeys(
    const std::string* key_alias, const CreateKeysConfig* config,
    const KeyFormat& key_format, const std::string* prompt_message,
    std::function<void(ErrorOr<KeyCreationResult> reply)> result) {
  std::string alias_error;
  if (!ValidateKeyAlias(key_alias, &alias_error)) {
    KeyCreationResult response;
    response.set_error(alias_error);
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  // Windows Hello creates one kind of key: RSA-2048, which signs. A request
  // is a list of key types in order of preference, so it works here if the
  // list names RSA-2048, and nothing else is ever created in its place. All of
  // this is settled in-band before Windows Hello is involved or any existing
  // key is touched.
  if (config != nullptr && config->key_types() != nullptr &&
      config->key_types()->empty()) {
    KeyCreationResult response;
    response.set_error("keyTypes must name at least one key type");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  // Windows Hello keys can't decrypt, with any algorithm. A signing-only key
  // would look like success to a caller that asked for a key that decrypts.
  if (config != nullptr && config->decryption_algorithms() != nullptr &&
      !config->decryption_algorithms()->empty()) {
    KeyCreationResult response;
    response.set_error(
        "Decryption keys are not supported on Windows: Windows Hello keys "
        "only sign.");
    response.set_code(BiometricError::kNotSupported);
    result(response);
    return;
  }

  // Without a list the default is RSA-2048, as on every platform.
  if (config != nullptr && config->key_types() != nullptr &&
      !ContainsKeyType(*config->key_types(), KeyType::kRsa2048)) {
    KeyCreationResult response;
    response.set_error(
        "None of the requested key types is supported on Windows: Windows "
        "Hello only creates RSA-2048 keys.");
    response.set_code(BiometricError::kNotSupported);
    result(response);
    return;
  }

  // Key attestation is Android-only. Silently ignoring the challenge would hand
  // back an unattested key the caller believes is attested, so unless the
  // attestation mode allows falling back, this fails in-band before Windows
  // Hello is involved or any existing key is touched.
  const AttestationMode attestation_mode =
      config != nullptr && config->attestation_mode() != nullptr
          ? *config->attestation_mode()
          : AttestationMode::kEnforceOnChallenge;
  if (config != nullptr && config->attestation_challenge() != nullptr &&
      attestation_mode != AttestationMode::kDisabled) {
    const auto& challenge = *config->attestation_challenge();
    if (challenge.empty() || challenge.size() > 128) {
      KeyCreationResult response;
      response.set_error(
          "attestationChallenge must be between 1 and 128 bytes");
      response.set_code(BiometricError::kInvalidInput);
      result(response);
      return;
    }
    const std::string unsupported =
        "Key attestation (attestationChallenge) is not supported on Windows.";
    if (attestation_mode == AttestationMode::kEnforceOnChallenge) {
      KeyCreationResult response;
      response.set_error(unsupported);
      response.set_code(BiometricError::kNotSupported);
      result(response);
      return;
    }
    result = [result, unsupported](ErrorOr<KeyCreationResult> reply) {
      if (reply.has_error() || reply.value().code() == nullptr ||
          *reply.value().code() != BiometricError::kSuccess) {
        result(std::move(reply));
        return;
      }
      KeyCreationResult created = reply.value();
      created.set_attestation_error_code(BiometricError::kNotSupported);
      created.set_attestation_error(unsupported);
      result(created);
    };
  }

  const std::optional<std::wstring> key_name = KeyNameForAlias(key_alias);
  if (!key_name.has_value()) {
    KeyCreationResult response;
    response.set_error("Invalid keyAlias");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }
  const std::optional<std::wstring> alias_marker = AliasMarkerFor(key_alias);

  // Bring Flutter window to foreground so Windows Hello dialog appears properly
  BringWindowToForeground();

  // Determine creation option based on failIfExists
  const bool fail_if_exists =
      (config != nullptr && config->fail_if_exists() != nullptr &&
       *config->fail_if_exists());

  const auto creation_option =
      fail_if_exists
          ? winrt::Windows::Security::Credentials::KeyCredentialCreationOption::
                FailIfExists
          : winrt::Windows::Security::Credentials::KeyCredentialCreationOption::
                ReplaceExisting;

  try {
    auto async_op = winrt::Windows::Security::Credentials::
        KeyCredentialManager::RequestCreateAsync(*key_name, creation_option);

    async_op.Completed([result, key_format, alias_marker](auto const& op,
                                                          auto status) {
      KeyCreationResult response;
      try {
        if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
          auto create_result = op.GetResults();

          if (create_result.Status() ==
              winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  Success) {
            auto credential = create_result.Credential();
            auto public_key_buffer = credential.RetrievePublicKey();
            auto public_key_bytes = IBufferToVector(public_key_buffer);
            auto public_key_formatted =
                FormatPublicKey(public_key_bytes, key_format);

            response.set_public_key(public_key_formatted);
            response.set_public_key_bytes(public_key_bytes);
            response.set_key_type(KeyType::kRsa2048);
            response.set_code(BiometricError::kSuccess);
            response.set_is_hybrid_mode(false);
            response.set_authentication_type(AuthenticationType::kUnknown);
            if (alias_marker.has_value()) {
              TrackAliasMarker(*alias_marker);
            }
          } else {
            std::string error_msg = "Failed to create key";
            BiometricError error_code = BiometricError::kUnknown;

            switch (create_result.Status()) {
              case winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  CredentialAlreadyExists:
                error_msg = "A key with the specified alias already exists";
                error_code = BiometricError::kKeyAlreadyExists;
                break;
              case winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  UserCanceled:
                error_msg = "User canceled the operation";
                error_code = BiometricError::kUserCanceled;
                break;
              case winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  NotFound:
                error_msg = "Windows Hello not found";
                error_code = BiometricError::kNotAvailable;
                break;
              case winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  SecurityDeviceLocked:
                error_msg = "Security device is locked";
                error_code = BiometricError::kLockedOut;
                break;
              default:
                break;
            }

            response.set_error(error_msg);
            response.set_code(error_code);
          }
        } else {
          response.set_error("Operation failed or was canceled");
          response.set_code(BiometricError::kUnknown);
        }
      } catch (const winrt::hresult_error& err) {
        response = KeyCreationResult();
        response.set_error(FormatWinrtError(err, "Failed to create key"));
        response.set_code(BiometricError::kUnknown);
      } catch (const std::exception& ex) {
        response = KeyCreationResult();
        response.set_error(ex.what());
        response.set_code(BiometricError::kUnknown);
      } catch (...) {
        response = KeyCreationResult();
        response.set_error("Failed to create key");
        response.set_code(BiometricError::kUnknown);
      }

      result(response);
    });
  } catch (const winrt::hresult_error& err) {
    KeyCreationResult response;
    response.set_error(FormatWinrtError(err, "Failed to create key"));
    response.set_code(BiometricError::kUnknown);
    result(response);
  } catch (const std::exception& ex) {
    KeyCreationResult response;
    response.set_error(ex.what());
    response.set_code(BiometricError::kUnknown);
    result(response);
  } catch (...) {
    KeyCreationResult response;
    response.set_error("Failed to create key");
    response.set_code(BiometricError::kUnknown);
    result(response);
  }
}

void BiometricSignaturePlugin::CreateSignature(
    const std::string& payload, const std::string* key_alias,
    const CreateSignatureConfig* config,
    const SignatureFormat& signature_format, const KeyFormat& key_format,
    const std::string* prompt_message,
    std::function<void(ErrorOr<SignatureResult> reply)> result) {
  if (payload.empty()) {
    SignatureResult response;
    response.set_error("Payload is required");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  std::vector<uint8_t> payload_bytes(payload.begin(), payload.end());
  CreateSignatureInternal(payload_bytes, key_alias, config, signature_format,
                          key_format, prompt_message, result);
}

void BiometricSignaturePlugin::CreateSignatureFromBytes(
    const std::vector<uint8_t>& payload, const std::string* key_alias,
    const CreateSignatureConfig* config,
    const SignatureFormat& signature_format, const KeyFormat& key_format,
    const std::string* prompt_message,
    std::function<void(ErrorOr<SignatureResult> reply)> result) {
  if (payload.empty()) {
    SignatureResult response;
    response.set_error("Payload is required");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  CreateSignatureInternal(payload, key_alias, config, signature_format,
                          key_format, prompt_message, result);
}

void BiometricSignaturePlugin::CreateSignatureInternal(
    const std::vector<uint8_t>& payload_bytes, const std::string* key_alias,
    const CreateSignatureConfig* config,
    const SignatureFormat& signature_format, const KeyFormat& key_format,
    const std::string* prompt_message,
    std::function<void(ErrorOr<SignatureResult> reply)> result) {
  std::string alias_error;
  if (!ValidateKeyAlias(key_alias, &alias_error)) {
    SignatureResult response;
    response.set_error(alias_error);
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  const std::optional<std::wstring> key_name = KeyNameForAlias(key_alias);
  if (!key_name.has_value()) {
    SignatureResult response;
    response.set_error("Invalid keyAlias");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  // Bring Flutter window to foreground so Windows Hello dialog appears properly
  BringWindowToForeground();

  try {
    auto async_op = winrt::Windows::Security::Credentials::
        KeyCredentialManager::OpenAsync(*key_name);

    async_op.Completed([result, payload_bytes, key_format,
                        signature_format](auto const& op, auto status) {
      SignatureResult response;
      try {
        if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
          auto open_result = op.GetResults();

          if (open_result.Status() ==
              winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  Success) {
            auto credential = open_result.Credential();
            auto data_buffer = VectorToIBuffer(payload_bytes);

            auto sign_op = credential.RequestSignAsync(data_buffer);
            sign_op.Completed([result, credential, key_format,
                               signature_format](auto const& sign_async,
                                                 auto sign_status) {
              SignatureResult resp;
              try {
                if (sign_status ==
                    winrt::Windows::Foundation::AsyncStatus::Completed) {
                  auto sign_result = sign_async.GetResults();

                  if (sign_result.Status() ==
                      winrt::Windows::Security::Credentials::
                          KeyCredentialStatus::Success) {
                    auto signature_buffer = sign_result.Result();
                    auto signature_bytes = IBufferToVector(signature_buffer);
                    auto signature_formatted =
                        FormatSignature(signature_bytes, signature_format);

                    auto public_key_buffer = credential.RetrievePublicKey();
                    auto public_key_bytes = IBufferToVector(public_key_buffer);
                    auto public_key_formatted =
                        FormatPublicKey(public_key_bytes, key_format);

                    resp.set_signature(signature_formatted);
                    resp.set_signature_bytes(signature_bytes);
                    resp.set_public_key(public_key_formatted);
                    resp.set_key_type(KeyType::kRsa2048);
                    resp.set_code(BiometricError::kSuccess);
                    resp.set_authentication_type(AuthenticationType::kUnknown);
                  } else {
                    std::string error_msg = "Signing failed";
                    BiometricError error_code = BiometricError::kUnknown;

                    switch (sign_result.Status()) {
                      case winrt::Windows::Security::Credentials::
                          KeyCredentialStatus::UserCanceled:
                        error_msg = "User canceled the operation";
                        error_code = BiometricError::kUserCanceled;
                        break;
                      case winrt::Windows::Security::Credentials::
                          KeyCredentialStatus::SecurityDeviceLocked:
                        error_msg = "Security device is locked";
                        error_code = BiometricError::kLockedOut;
                        break;
                      default:
                        break;
                    }

                    resp.set_error(error_msg);
                    resp.set_code(error_code);
                  }
                } else {
                  resp.set_error("Signing operation failed");
                  resp.set_code(BiometricError::kUnknown);
                }
              } catch (const winrt::hresult_error& err) {
                resp = SignatureResult();
                resp.set_error(
                    FormatWinrtError(err, "Signing operation failed"));
                resp.set_code(BiometricError::kUnknown);
              } catch (const std::exception& ex) {
                resp = SignatureResult();
                resp.set_error(ex.what());
                resp.set_code(BiometricError::kUnknown);
              } catch (...) {
                resp = SignatureResult();
                resp.set_error("Signing operation failed");
                resp.set_code(BiometricError::kUnknown);
              }

              result(resp);
            });
            return;  // Don't call result here, the nested callback will
          } else {
            response.set_error("Key not found. Please create keys first.");
            response.set_code(BiometricError::kKeyNotFound);
          }
        } else {
          response.set_error("Failed to open key");
          response.set_code(BiometricError::kUnknown);
        }
      } catch (const winrt::hresult_error& err) {
        response = SignatureResult();
        response.set_error(FormatWinrtError(err, "Failed to open key"));
        response.set_code(BiometricError::kUnknown);
      } catch (const std::exception& ex) {
        response = SignatureResult();
        response.set_error(ex.what());
        response.set_code(BiometricError::kUnknown);
      } catch (...) {
        response = SignatureResult();
        response.set_error("Failed to open key");
        response.set_code(BiometricError::kUnknown);
      }

      result(response);
    });
  } catch (const winrt::hresult_error& err) {
    SignatureResult response;
    response.set_error(FormatWinrtError(err, "Failed to open key"));
    response.set_code(BiometricError::kUnknown);
    result(response);
  } catch (const std::exception& ex) {
    SignatureResult response;
    response.set_error(ex.what());
    response.set_code(BiometricError::kUnknown);
    result(response);
  } catch (...) {
    SignatureResult response;
    response.set_error("Failed to open key");
    response.set_code(BiometricError::kUnknown);
    result(response);
  }
}

namespace {

void VerifyKeyAbsent(const std::wstring& key_name,
                     const std::optional<std::wstring>& alias_marker,
                     std::function<void(bool deleted)> done) {
  try {
    auto open_op = winrt::Windows::Security::Credentials::
        KeyCredentialManager::OpenAsync(key_name);
    open_op.Completed([alias_marker, done](auto const& open_async,
                                           auto open_status) {
      bool absent = false;
      try {
        if (open_status ==
            winrt::Windows::Foundation::AsyncStatus::Completed) {
          auto open_result = open_async.GetResults();
          if (open_result.Status() ==
              winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  NotFound) {
            absent = true;
          }
        }
      } catch (...) {
        absent = false;
      }
      if (absent && alias_marker.has_value()) {
        UntrackAliasMarker(*alias_marker);
      }
      done(absent);
    });
  } catch (...) {
    done(false);
  }
}

void DeleteSingleKey(const std::wstring& key_name,
                     const std::optional<std::wstring>& alias_marker,
                     std::function<void(bool deleted)> done) {
  try {
    auto delete_op = winrt::Windows::Security::Credentials::
        KeyCredentialManager::DeleteAsync(key_name);
    delete_op.Completed([key_name, alias_marker, done](auto const& op,
                                                       auto status) {
      bool deleted = false;
      if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
        try {
          op.GetResults();
          deleted = true;
        } catch (...) {
          deleted = false;
        }
      }
      if (deleted) {
        if (alias_marker.has_value()) {
          UntrackAliasMarker(*alias_marker);
        }
        done(true);
        return;
      }
      VerifyKeyAbsent(key_name, alias_marker, done);
    });
  } catch (...) {
    done(false);
  }
}

struct DeleteTarget {
  std::wstring key_name;
  std::optional<std::wstring> alias_marker;
};

}  // namespace

void BiometricSignaturePlugin::DeleteKeys(
    const std::string* key_alias,
    std::function<void(ErrorOr<bool> reply)> result) {
  std::string alias_error;
  if (!ValidateKeyAlias(key_alias, &alias_error)) {
    result(FlutterError("invalidInput", alias_error));
    return;
  }

  const std::optional<std::wstring> key_name = KeyNameForAlias(key_alias);
  if (!key_name.has_value()) {
    result(FlutterError("invalidInput", "Invalid keyAlias"));
    return;
  }
  const std::optional<std::wstring> alias_marker = AliasMarkerFor(key_alias);

  DeleteSingleKey(*key_name, alias_marker,
                  [result](bool deleted) { result(deleted); });
}

// Helper: sequentially delete keys one at a time, then call the completion.
static void DeleteKeysRecursive(
    std::shared_ptr<std::vector<DeleteTarget>> targets,
    size_t index,
    std::shared_ptr<bool> all_succeeded,
    std::function<void(ErrorOr<bool> reply)> result) {
  try {
    if (index >= targets->size()) {
      result(*all_succeeded);
      return;
    }

    const DeleteTarget target = (*targets)[index];
    DeleteSingleKey(
        target.key_name, target.alias_marker,
        [targets, index, all_succeeded, result](bool deleted) {
          if (!deleted) {
            *all_succeeded = false;
          }
          DeleteKeysRecursive(targets, index + 1, all_succeeded, result);
        });
  } catch (...) {
    result(false);
  }
}

void BiometricSignaturePlugin::DeleteAllKeys(
    std::function<void(ErrorOr<bool> reply)> result) {
  try {
    auto targets = std::make_shared<std::vector<DeleteTarget>>();
    targets->push_back({kDefaultKeyName, std::nullopt});
    for (auto const& marker : TrackedAliasMarkers()) {
      targets->push_back({KeyNameFromAliasMarker(marker), marker});
    }
    auto all_succeeded = std::make_shared<bool>(true);
    DeleteKeysRecursive(targets, 0, all_succeeded, result);
  } catch (...) {
    result(false);
  }
}

// A key that may exist, and the alias to report if it does: null for the
// default key.
struct AliasCandidate {
  std::wstring key_name;
  flutter::EncodableValue alias;
};

// Opens each candidate's key in turn and collects the aliases whose Windows
// Hello key exists: a marker can outlive its key.
static void CollectAliasesRecursive(
    std::shared_ptr<std::vector<AliasCandidate>> candidates,
    size_t index,
    std::shared_ptr<flutter::EncodableList> aliases,
    std::function<void(ErrorOr<flutter::EncodableList> reply)> result) {
  try {
    if (index >= candidates->size()) {
      result(*aliases);
      return;
    }

    auto async_op =
        winrt::Windows::Security::Credentials::KeyCredentialManager::OpenAsync(
            (*candidates)[index].key_name);

    async_op.Completed([candidates, index, aliases, result](auto const& op,
                                                            auto status) {
      try {
        if (status == winrt::Windows::Foundation::AsyncStatus::Completed &&
            op.GetResults().Status() ==
                winrt::Windows::Security::Credentials::KeyCredentialStatus::
                    Success) {
          aliases->push_back((*candidates)[index].alias);
        }
      } catch (const winrt::hresult_error& err) {
        result(FlutterError("notAvailable",
                            FormatWinrtError(err, "Failed to list key aliases")));
        return;
      } catch (const std::exception& ex) {
        result(FlutterError("notAvailable", ex.what()));
        return;
      } catch (...) {
        result(FlutterError("notAvailable", "Failed to list key aliases"));
        return;
      }
      CollectAliasesRecursive(candidates, index + 1, aliases, result);
    });
  } catch (const winrt::hresult_error& err) {
    result(FlutterError("notAvailable",
                        FormatWinrtError(err, "Failed to list key aliases")));
  } catch (const std::exception& ex) {
    result(FlutterError("notAvailable", ex.what()));
  } catch (...) {
    result(FlutterError("notAvailable", "Failed to list key aliases"));
  }
}

void BiometricSignaturePlugin::ListKeyAliases(
    std::function<void(ErrorOr<flutter::EncodableList> reply)> result) {
  try {
    // The default key first, as null, then the tracked named aliases in order.
    auto candidates = std::make_shared<std::vector<AliasCandidate>>();
    candidates->push_back({kDefaultKeyName, flutter::EncodableValue()});
    for (auto const& marker : TrackedAliasMarkers()) {
      const std::optional<std::string> alias = AliasFromMarker(marker);
      if (!alias.has_value()) {
        continue;
      }
      candidates->push_back({KeyNameFromAliasMarker(marker),
                             flutter::EncodableValue(*alias)});
    }
    CollectAliasesRecursive(candidates, 0,
                            std::make_shared<flutter::EncodableList>(), result);
  } catch (const winrt::hresult_error& err) {
    result(FlutterError("notAvailable",
                        FormatWinrtError(err, "Failed to list key aliases")));
  } catch (const std::exception& ex) {
    result(FlutterError("notAvailable", ex.what()));
  } catch (...) {
    result(FlutterError("notAvailable", "Failed to list key aliases"));
  }
}

void BiometricSignaturePlugin::GetKeyInfo(
    const std::string* key_alias, bool check_validity,
    const KeyFormat& key_format,
    std::function<void(ErrorOr<KeyInfo> reply)> result) {
  std::string alias_error;
  if (!ValidateKeyAlias(key_alias, &alias_error)) {
    result(FlutterError("invalidInput", alias_error));
    return;
  }

  const std::optional<std::wstring> key_name = KeyNameForAlias(key_alias);
  if (!key_name.has_value()) {
    result(FlutterError("invalidInput", "Invalid keyAlias"));
    return;
  }

  try {
    auto async_op =
        winrt::Windows::Security::Credentials::KeyCredentialManager::OpenAsync(
            *key_name);

    async_op.Completed([result, key_format, check_validity](auto const& op,
                                                            auto status) {
      try {
        KeyInfo response;

        if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
          auto open_result = op.GetResults();

          if (open_result.Status() ==
              winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  Success) {
            auto credential = open_result.Credential();
            auto public_key_buffer = credential.RetrievePublicKey();
            auto public_key_bytes = IBufferToVector(public_key_buffer);
            auto public_key_formatted =
                FormatPublicKey(public_key_bytes, key_format);

            response.set_exists(true);
            if (check_validity) {
              response.set_is_valid(true);
            }
            // Windows Hello always authenticates. It doesn't say whether the
            // TPM holds the key, so the security level stays unset.
            response.set_requires_authentication(true);
            response.set_key_type(KeyType::kRsa2048);
            response.set_is_hybrid_mode(false);
            response.set_public_key(public_key_formatted);
          } else {
            response.set_exists(false);
          }
        } else {
          response.set_exists(false);
        }

        result(response);
      } catch (const winrt::hresult_error& err) {
        result(FlutterError("notAvailable",
                            FormatWinrtError(err, "Failed to get key info")));
      } catch (const std::exception& ex) {
        result(FlutterError("notAvailable", ex.what()));
      } catch (...) {
        result(FlutterError("notAvailable", "Failed to get key info"));
      }
    });
  } catch (const winrt::hresult_error& err) {
    result(FlutterError("notAvailable",
                        FormatWinrtError(err, "Failed to get key info")));
  } catch (const std::exception& ex) {
    result(FlutterError("notAvailable", ex.what()));
  } catch (...) {
    result(FlutterError("notAvailable", "Failed to get key info"));
  }
}

void BiometricSignaturePlugin::Decrypt(
    const std::string &payload, const std::string *key_alias,
    const PayloadFormat &payload_format, const DecryptConfig *config,
    const std::string *prompt_message,
    std::function<void(ErrorOr<DecryptResult> reply)> result) {

  DecryptResult response;
  response.set_error(
      "Decryption is not supported on Windows. "
      "Windows Hello is designed for authentication and signing only.");
  response.set_code(BiometricError::kNotAvailable);
  result(response);
}

void BiometricSignaturePlugin::DecryptBytes(
    const std::vector<uint8_t> &payload, const std::string *key_alias,
    const DecryptConfig *config, const std::string *prompt_message,
    std::function<void(ErrorOr<DecryptResult> reply)> result) {

  // As Decrypt: Windows Hello keys only sign.
  DecryptResult response;
  response.set_error(
      "Decryption is not supported on Windows. "
      "Windows Hello is designed for authentication and signing only.");
  response.set_code(BiometricError::kNotAvailable);
  result(response);
}

void BiometricSignaturePlugin::SupportedDecryptionAlgorithms(
    const flutter::EncodableList *algorithms_to_check,
    std::function<void(ErrorOr<flutter::EncodableList> reply)> result) {
  // Windows Hello keys only sign: nothing decrypts here, with any algorithm.
  result(flutter::EncodableList());
}

namespace {

SimplePromptResult MakeSimplePromptError(const std::string& message) {
  SimplePromptResult resp;
  resp.set_success(false);
  resp.set_error(message);
  resp.set_code(BiometricError::kUnknown);
  return resp;
}

}  // namespace

void BiometricSignaturePlugin::SimplePrompt(
    const std::string& prompt_message, const SimplePromptConfig* config,
    std::function<void(ErrorOr<SimplePromptResult> reply)> result) {
  // Bring Flutter window to foreground so Windows Hello dialog appears properly
  BringWindowToForeground();

  // First check if Windows Hello is available
  try {
    auto is_supported_op = winrt::Windows::Security::Credentials::
        KeyCredentialManager::IsSupportedAsync();

    is_supported_op.Completed([result](auto const& support_op,
                                       auto support_status) {
      try {
        if (support_status !=
            winrt::Windows::Foundation::AsyncStatus::Completed) {
          result(MakeSimplePromptError(
              "Failed to check Windows Hello availability"));
          return;
        }

        const bool is_supported = support_op.GetResults();
        if (!is_supported) {
          SimplePromptResult response;
          response.set_success(false);
          response.set_error("Windows Hello is not configured on this device");
          response.set_code(BiometricError::kNotAvailable);
          result(response);
          return;
        }

        // Use RequestSignAsync on the default key to trigger authentication
        auto open_op = winrt::Windows::Security::Credentials::
            KeyCredentialManager::OpenAsync(kDefaultKeyName);

        open_op.Completed([result](auto const& op, auto status) {
          try {
            if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
              auto open_result = op.GetResults();

              if (open_result.Status() ==
                  winrt::Windows::Security::Credentials::KeyCredentialStatus::
                      Success) {
                auto credential = open_result.Credential();
                std::vector<uint8_t> dummy_data = {0x00};
                auto data_buffer = VectorToIBuffer(dummy_data);

                auto sign_op = credential.RequestSignAsync(data_buffer);
                sign_op.Completed([result](auto const& sign_async,
                                          auto sign_status) {
                  SimplePromptResult resp;
                  try {
                    if (sign_status ==
                        winrt::Windows::Foundation::AsyncStatus::Completed) {
                      auto sign_result = sign_async.GetResults();

                      if (sign_result.Status() ==
                          winrt::Windows::Security::Credentials::
                              KeyCredentialStatus::Success) {
                        resp.set_success(true);
                        resp.set_code(BiometricError::kSuccess);
                        resp.set_authentication_type(
                            AuthenticationType::kUnknown);
                      } else {
                        resp.set_success(false);
                        BiometricError error_code = BiometricError::kUnknown;
                        std::string error_msg = "Authentication failed";

                        switch (sign_result.Status()) {
                          case winrt::Windows::Security::Credentials::
                              KeyCredentialStatus::UserCanceled:
                            error_msg = "User canceled the operation";
                            error_code = BiometricError::kUserCanceled;
                            break;
                          case winrt::Windows::Security::Credentials::
                              KeyCredentialStatus::SecurityDeviceLocked:
                            error_msg = "Security device is locked";
                            error_code = BiometricError::kLockedOut;
                            break;
                          default:
                            break;
                        }

                        resp.set_error(error_msg);
                        resp.set_code(error_code);
                      }
                    } else {
                      resp.set_success(false);
                      resp.set_error("Authentication operation failed");
                      resp.set_code(BiometricError::kUnknown);
                    }
                  } catch (const winrt::hresult_error& err) {
                    resp = MakeSimplePromptError(FormatWinrtError(
                        err, "Authentication operation failed"));
                  } catch (const std::exception& ex) {
                    resp = MakeSimplePromptError(ex.what());
                  } catch (...) {
                    resp =
                        MakeSimplePromptError("Authentication operation failed");
                  }

                  result(resp);
                });
                return;
              }
            }

            // No key exists - create a temporary key to trigger authentication
            auto create_op = winrt::Windows::Security::Credentials::
                KeyCredentialManager::RequestCreateAsync(
                    L"BiometricSignatureTemp",
                    winrt::Windows::Security::Credentials::
                        KeyCredentialCreationOption::ReplaceExisting);

            create_op.Completed([result](auto const& create_async,
                                         auto create_status) {
              SimplePromptResult resp;
              try {
                if (create_status ==
                    winrt::Windows::Foundation::AsyncStatus::Completed) {
                  auto create_result = create_async.GetResults();

                  if (create_result.Status() ==
                      winrt::Windows::Security::Credentials::
                          KeyCredentialStatus::Success) {
                    try {
                      winrt::Windows::Security::Credentials::
                          KeyCredentialManager::DeleteAsync(
                              L"BiometricSignatureTemp");
                    } catch (...) {
                      // Best-effort cleanup of temporary credential.
                    }

                    resp.set_success(true);
                    resp.set_code(BiometricError::kSuccess);
                    resp.set_authentication_type(AuthenticationType::kUnknown);
                  } else {
                    resp.set_success(false);
                    BiometricError error_code = BiometricError::kUnknown;
                    std::string error_msg = "Authentication failed";

                    switch (create_result.Status()) {
                      case winrt::Windows::Security::Credentials::
                          KeyCredentialStatus::UserCanceled:
                        error_msg = "User canceled the operation";
                        error_code = BiometricError::kUserCanceled;
                        break;
                      case winrt::Windows::Security::Credentials::
                          KeyCredentialStatus::NotFound:
                        error_msg = "Windows Hello not found";
                        error_code = BiometricError::kNotAvailable;
                        break;
                      case winrt::Windows::Security::Credentials::
                          KeyCredentialStatus::SecurityDeviceLocked:
                        error_msg = "Security device is locked";
                        error_code = BiometricError::kLockedOut;
                        break;
                      default:
                        break;
                    }

                    resp.set_error(error_msg);
                    resp.set_code(error_code);
                  }
                } else {
                  resp.set_success(false);
                  resp.set_error(
                      "Authentication operation failed or was canceled");
                  resp.set_code(BiometricError::kUnknown);
                }
              } catch (const winrt::hresult_error& err) {
                resp = MakeSimplePromptError(
                    FormatWinrtError(err, "Authentication operation failed"));
              } catch (const std::exception& ex) {
                resp = MakeSimplePromptError(ex.what());
              } catch (...) {
                resp = MakeSimplePromptError("Authentication operation failed");
              }

              result(resp);
            });
          } catch (const winrt::hresult_error& err) {
            result(MakeSimplePromptError(
                FormatWinrtError(err, "Authentication operation failed")));
          } catch (const std::exception& ex) {
            result(MakeSimplePromptError(ex.what()));
          } catch (...) {
            result(MakeSimplePromptError("Authentication operation failed"));
          }
        });
      } catch (const winrt::hresult_error& err) {
        result(MakeSimplePromptError(
            FormatWinrtError(err, "Failed to check Windows Hello availability")));
      } catch (const std::exception& ex) {
        result(MakeSimplePromptError(ex.what()));
      } catch (...) {
        result(
            MakeSimplePromptError("Failed to check Windows Hello availability"));
      }
    });
  } catch (const winrt::hresult_error& err) {
    result(MakeSimplePromptError(
        FormatWinrtError(err, "Failed to check Windows Hello availability")));
  } catch (const std::exception& ex) {
    result(MakeSimplePromptError(ex.what()));
  } catch (...) {
    result(MakeSimplePromptError("Failed to check Windows Hello availability"));
  }
}

void BiometricSignaturePlugin::IsDeviceLockSet(
    std::function<void(ErrorOr<bool> reply)> result) {
  try {
    auto async_op = winrt::Windows::Security::Credentials::
        KeyCredentialManager::IsSupportedAsync();

    async_op.Completed([result](auto const& op, auto status) {
      bool supported = false;
      try {
        if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
          supported = op.GetResults();
        }
      } catch (...) {
        supported = false;
      }
      result(supported);
    });
  } catch (...) {
    result(false);
  }
}

void BiometricSignaturePlugin::SupportedKeyTypes(
    const flutter::EncodableList *types_to_check,
    std::function<void(ErrorOr<flutter::EncodableList> reply)> result) {
  // RSA-2048 is the only type Windows Hello creates.
  flutter::EncodableList supported;
  if (types_to_check == nullptr ||
      ContainsKeyType(*types_to_check, KeyType::kRsa2048)) {
    supported.push_back(flutter::CustomEncodableValue(KeyType::kRsa2048));
  }
  result(supported);
}

} // namespace biometric_signature
