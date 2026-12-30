#include "biometric_signature_plugin.h"

#include "alias_index.h"

#include <objbase.h>
#include <windows.h>
#include <bcrypt.h>
#include <robuffer.h>



// C++/WinRT Windows Hello APIs
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Credentials.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Streams.h>

#include <flutter/plugin_registrar_windows.h>

#include <any>
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <limits>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>


// Base64 encoding utility (crypt32, advapi32, bcrypt linked via CMake)
#include <wincrypt.h>

namespace biometric_signature {

namespace {

// Windows Hello can't enumerate keys, so every named alias with a key is
// recorded as a marker in local settings or in the registry (unpackaged apps
// and settings failures). The default key is always checked directly.
// Releases before 13.3.0 also recorded the default key, as "__default__",
// which collided with a named alias of that name. Such a marker is now read
// as the named alias "__default__", whose key won't exist if the marker was
// written for the default key, so it is harmless.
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

void WipeBytes(std::vector<uint8_t>& buf) noexcept {
  if (!buf.empty()) {
    SecureZeroMemory(buf.data(), buf.size());
    buf.clear();
  }
}

void WipeString(std::string& str) noexcept {
  if (!str.empty()) {
    SecureZeroMemory(&str[0], str.size());
    str.clear();
  }
}

void WipeIBuffer(
    const winrt::Windows::Storage::Streams::IBuffer& buffer) noexcept {
  if (buffer == nullptr) {
    return;
  }
  try {
    const uint32_t length = buffer.Length();
    if (length == 0) {
      return;
    }
    auto byte_access =
        buffer.try_as<::Windows::Storage::Streams::IBufferByteAccess>();
    if (byte_access) {
      uint8_t* raw = nullptr;
      if (SUCCEEDED(byte_access->Buffer(&raw)) && raw != nullptr) {
        SecureZeroMemory(raw, length);
      }
    }
  } catch (...) {
    // Best-effort zeroization.
  }
}

struct SensitiveBytes {
  std::vector<uint8_t> data;
  explicit SensitiveBytes(std::vector<uint8_t> bytes) noexcept
      : data(std::move(bytes)) {}
  SensitiveBytes(const SensitiveBytes&) = delete;
  SensitiveBytes& operator=(const SensitiveBytes&) = delete;
  ~SensitiveBytes() noexcept { WipeBytes(data); }
};

struct SensitiveBuffer {
  winrt::Windows::Storage::Streams::IBuffer buffer{nullptr};
  explicit SensitiveBuffer(
      winrt::Windows::Storage::Streams::IBuffer buf) noexcept
      : buffer(std::move(buf)) {}
  SensitiveBuffer(const SensitiveBuffer&) = delete;
  SensitiveBuffer& operator=(const SensitiveBuffer&) = delete;
  void Wipe() noexcept {
    WipeIBuffer(buffer);
    buffer = nullptr;
  }
  ~SensitiveBuffer() noexcept { Wipe(); }
};

template <typename Fn>
class ScopeExit {
 public:
  explicit ScopeExit(Fn fn) noexcept : fn_(std::move(fn)) {}
  ScopeExit(const ScopeExit&) = delete;
  ScopeExit& operator=(const ScopeExit&) = delete;
  ~ScopeExit() noexcept { fn_(); }

 private:
  Fn fn_;
};

std::string FormatWinrtError(const winrt::hresult_error& err,
                             const std::string& fallback_prefix) {
  std::ostringstream oss;
  oss << fallback_prefix << " (0x" << std::hex << std::uppercase
      << static_cast<uint32_t>(static_cast<int32_t>(err.code())) << ")";
  return oss.str();
}

bool ValidateKeyAlias(const std::string* key_alias, AliasUse use,
                      std::string* error_out) {
  if (const char* error = KeyAliasError(key_alias, use)) {
    *error_out = error;
    return false;
  }
  std::wstring unused;
  if (key_alias && !Utf8ToWide(*key_alias, &unused)) {
    *error_out = "keyAlias must be valid UTF-8";
    return false;
  }
  return true;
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

class ScopedBCryptAlg {
 public:
  ScopedBCryptAlg() = default;
  ~ScopedBCryptAlg() {
    if (handle_ != nullptr) {
      BCryptCloseAlgorithmProvider(handle_, 0);
    }
  }
  ScopedBCryptAlg(const ScopedBCryptAlg&) = delete;
  ScopedBCryptAlg& operator=(const ScopedBCryptAlg&) = delete;
  BCRYPT_ALG_HANDLE get() const { return handle_; }
  BCRYPT_ALG_HANDLE* out_ptr() { return &handle_; }

 private:
  BCRYPT_ALG_HANDLE handle_ = nullptr;
};

class ScopedBCryptHash {
 public:
  ScopedBCryptHash() = default;
  ~ScopedBCryptHash() {
    if (handle_ != nullptr) {
      BCryptDestroyHash(handle_);
    }
  }
  ScopedBCryptHash(const ScopedBCryptHash&) = delete;
  ScopedBCryptHash& operator=(const ScopedBCryptHash&) = delete;
  BCRYPT_HASH_HANDLE get() const { return handle_; }
  BCRYPT_HASH_HANDLE* out_ptr() { return &handle_; }

 private:
  BCRYPT_HASH_HANDLE handle_ = nullptr;
};

std::string BytesToLowerHex(const uint8_t* data, size_t size) {
  static constexpr char kHexDigits[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(size * 2U);
  for (size_t i = 0; i < size; ++i) {
    const uint8_t byte_val = data[i];
    hex.push_back(kHexDigits[(byte_val >> 4U) & 0x0FU]);
    hex.push_back(kHexDigits[byte_val & 0x0FU]);
  }
  return hex;
}

std::string Sha256Hex(const std::string& input) {
  if (input.size() > static_cast<size_t>((std::numeric_limits<ULONG>::max)())) {
    throw std::length_error("Input exceeds maximum hash size");
  }

  ScopedBCryptAlg alg;
  if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(
          alg.out_ptr(), BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
    throw std::runtime_error("Failed to open SHA-256 provider");
  }

  DWORD object_len = 0;
  DWORD hash_len = 0;
  ULONG cb_data = 0;
  if (!BCRYPT_SUCCESS(BCryptGetProperty(
          alg.get(), BCRYPT_OBJECT_LENGTH,
          reinterpret_cast<PUCHAR>(&object_len), sizeof(object_len), &cb_data,
          0)) ||
      !BCRYPT_SUCCESS(BCryptGetProperty(
          alg.get(), BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len),
          sizeof(hash_len), &cb_data, 0)) ||
      object_len == 0 || hash_len == 0) {
    throw std::runtime_error("Failed to query SHA-256 properties");
  }

  // Declare hash_object before hash so hash is destroyed first.
  std::vector<uint8_t> hash_object(static_cast<size_t>(object_len));
  ScopedBCryptHash hash;
  if (!BCRYPT_SUCCESS(BCryptCreateHash(
          alg.get(), hash.out_ptr(), hash_object.data(),
          static_cast<ULONG>(hash_object.size()), nullptr, 0, 0))) {
    throw std::runtime_error("Failed to create SHA-256 hash");
  }

  if (!input.empty() &&
      !BCRYPT_SUCCESS(BCryptHashData(
          hash.get(),
          reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
          static_cast<ULONG>(input.size()), 0))) {
    throw std::runtime_error("Failed to hash data");
  }

  std::vector<uint8_t> digest(static_cast<size_t>(hash_len));
  if (!BCRYPT_SUCCESS(BCryptFinishHash(
          hash.get(), digest.data(), static_cast<ULONG>(digest.size()), 0))) {
    throw std::runtime_error("Failed to finalize SHA-256 hash");
  }

  return BytesToLowerHex(digest.data(), digest.size());
}

std::vector<uint8_t> GenerateRandomNonce(size_t length) {
  if (length == 0 ||
      length > static_cast<size_t>((std::numeric_limits<ULONG>::max)())) {
    throw std::invalid_argument("Invalid nonce length");
  }
  std::vector<uint8_t> nonce(length);
  const NTSTATUS status = BCryptGenRandom(
      nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (!BCRYPT_SUCCESS(status)) {
    WipeBytes(nonce);
    throw std::runtime_error("Failed to generate random nonce");
  }
  return nonce;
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
    throw std::runtime_error("Cannot determine the alias registry path");
  }
  const std::string hash_hex = Sha256Hex(utf8_path);
  std::wstring wide_hash;
  if (!Utf8ToWide(hash_hex, &wide_hash)) {
    throw std::runtime_error("Cannot determine the alias registry path");
  }
  return std::wstring(kRegistryAliasesSubkeyPrefix) + wide_hash +
         kRegistryAliasesSubkeySuffix;
}

bool HasPackageIdentity() {
  constexpr LONG kAppModelErrorNoPackage = 15700L;
  using GetCurrentPackageFullNameFn = LONG(WINAPI*)(UINT32*, PWSTR);

  HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
  if (kernel32 == nullptr) {
    winrt::throw_last_error();
  }

  auto get_package_full_name = reinterpret_cast<GetCurrentPackageFullNameFn>(
      GetProcAddress(kernel32, "GetCurrentPackageFullName"));
  if (get_package_full_name == nullptr) {
    winrt::throw_last_error();
  }

  UINT32 length = 0;
  const LONG rc = get_package_full_name(&length, nullptr);
  if (rc == kAppModelErrorNoPackage) {
    return false;
  }
  if (rc != ERROR_INSUFFICIENT_BUFFER) {
    winrt::check_win32(rc);
  }
  return true;
}

// The first use of an alias store can legitimately find no subkey. Other
// errors, including access denied, cannot establish that there are no keys.
bool RegistryEntryExists(LONG status) {
  if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) {
    return false;
  }
  winrt::check_win32(status);
  return true;
}

struct RegistryAliasStore final : AliasStore {
  void Insert(const std::wstring& marker) const override {
    ScopedRegKey key;
    winrt::check_win32(RegCreateKeyExW(
        HKEY_CURRENT_USER, RegistryAliasSubkeyPath().c_str(), 0, nullptr,
        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, key.out_ptr(), nullptr));
    const DWORD marker_value = 1U;
    winrt::check_win32(RegSetValueExW(
        key.get(), marker.c_str(), 0, REG_DWORD,
        reinterpret_cast<const BYTE*>(&marker_value),
        static_cast<DWORD>(sizeof(marker_value))));
  }

  void Remove(const std::wstring& marker) const override {
    if (marker.empty() || marker.find(L'\0') != std::wstring::npos) {
      throw std::runtime_error("Invalid Windows Hello alias marker");
    }
    ScopedRegKey key;
    if (RegistryEntryExists(RegOpenKeyExW(
            HKEY_CURRENT_USER, RegistryAliasSubkeyPath().c_str(), 0,
            KEY_SET_VALUE, key.out_ptr()))) {
      RegistryEntryExists(RegDeleteValueW(key.get(), marker.c_str()));
    }
  }

  void ReadInto(AliasMarkers& markers) const override {
    ScopedRegKey key;
    if (!RegistryEntryExists(RegOpenKeyExW(
            HKEY_CURRENT_USER, RegistryAliasSubkeyPath().c_str(), 0,
            KEY_QUERY_VALUE, key.out_ptr()))) {
      return;
    }

    const auto query_index = [&](DWORD* count, DWORD* max_length,
                                 FILETIME* last_write) {
      winrt::check_win32(RegQueryInfoKeyW(
          key.get(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
          count, max_length, nullptr, nullptr, last_write));
    };
    constexpr int kMaxAttempts = 5;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
      DWORD value_count = 0;
      DWORD max_name_len = 0;
      FILETIME before{};
      query_index(&value_count, &max_name_len, &before);

      if (max_name_len == (std::numeric_limits<DWORD>::max)()) {
        throw std::overflow_error("Registry value name length overflow");
      }

      const DWORD capacity = max_name_len + 1U;
      std::vector<wchar_t> name(static_cast<size_t>(capacity));
      AliasMarkers batch;
      bool retry = false;

      for (DWORD i = 0; i < value_count; ++i) {
        DWORD name_len = capacity;
        DWORD type = 0;
        const LONG status = RegEnumValueW(
            key.get(), i, name.data(), &name_len, nullptr, &type, nullptr,
            nullptr);
        if (status == ERROR_NO_MORE_ITEMS || status == ERROR_MORE_DATA) {
          retry = true;
          break;
        }
        winrt::check_win32(status);
        if (name_len > 0 && type == REG_DWORD) {
          batch.emplace(name.data(), static_cast<size_t>(name_len));
        }
      }

      if (retry) {
        continue;
      }
      // Concurrent deletion can shift an unread marker into an earlier slot.
      // Only publish the batch if the same index was read throughout.
      DWORD final_count = 0;
      FILETIME after{};
      query_index(&final_count, nullptr, &after);
      if (value_count == final_count && CompareFileTime(&before, &after) == 0) {
        markers.insert(batch.begin(), batch.end());
        return;
      }
    }

    throw std::runtime_error("Alias registry changed concurrently");
  }
};

struct SettingsAliasStore final : AliasStore {
  static auto Values() {
    return winrt::Windows::Storage::ApplicationData::Current()
        .LocalSettings()
        .Values();
  }

  void Insert(const std::wstring& marker) const override {
    Values().Insert(winrt::hstring(kAliasMarkerPrefix + marker),
                    winrt::box_value(true));
  }

  void Remove(const std::wstring& marker) const override {
    Values().TryRemove(winrt::hstring(kAliasMarkerPrefix + marker));
  }

  void ReadInto(AliasMarkers& markers) const override {
    for (auto const& entry : Values()) {
      const auto key = entry.Key();
      CollectSettingsAlias(key.c_str(), key.size(), markers);
    }
  }
};

AliasIndex CurrentAliasIndex() {
  static const SettingsAliasStore settings;
  static const RegistryAliasStore registry;
  return {HasPackageIdentity() ? &settings : nullptr, registry};
}

bool UntrackAliasMarker(const std::optional<std::wstring>& marker) noexcept {
  try {
    return !marker || CurrentAliasIndex().Remove(*marker);
  } catch (...) {
    return false;
  }
}

// Base64 encode bytes
std::string Base64Encode(const std::vector<uint8_t> &data) {
  if (data.empty())
    return "";
  if (data.size() > static_cast<size_t>((std::numeric_limits<DWORD>::max)())) {
    throw std::length_error("Data exceeds maximum Base64 input size");
  }
  const DWORD input_len = static_cast<DWORD>(data.size());
  DWORD size = 0;
  if (!CryptBinaryToStringA(data.data(), input_len,
                            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr,
                            &size) ||
      size == 0) {
    throw std::runtime_error("Base64 encoding failed");
  }
  std::string result(static_cast<size_t>(size), '\0');
  if (!CryptBinaryToStringA(data.data(), input_len,
                            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                            &result[0], &size) ||
      static_cast<size_t>(size) > result.size()) {
    WipeString(result);
    throw std::runtime_error("Base64 encoding failed");
  }
  result.resize(static_cast<size_t>(size));
  if (!result.empty() && result.back() == '\0') {
    result.pop_back();
  }
  return result;
}

// Hex encode bytes
std::string HexEncode(const std::vector<uint8_t> &data) {
  if (data.empty())
    return "";
  return BytesToLowerHex(data.data(), data.size());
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
  if (data.size() >
      static_cast<size_t>((std::numeric_limits<uint32_t>::max)())) {
    throw std::length_error("Data exceeds maximum buffer size");
  }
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
static std::atomic<HWND> g_window_handle{nullptr};

// Helper function to bring the Flutter window to the foreground
static void BringWindowToForeground() {
  HWND hwnd = g_window_handle.load(std::memory_order_acquire);
  if (hwnd != nullptr && IsWindow(hwnd)) {
    SetForegroundWindow(hwnd);
    SetFocus(hwnd);
  }
}

// static
void BiometricSignaturePlugin::RegisterWithRegistrar(
    flutter::PluginRegistrarWindows *registrar) {
  auto plugin = std::make_unique<BiometricSignaturePlugin>();

  // Get the Flutter window handle for bringing it to foreground before Windows
  // Hello dialogs
  flutter::FlutterView *view = registrar->GetView();
  if (view != nullptr) {
    HWND hwnd = view->GetNativeWindow();
    plugin->window_handle_ = hwnd;
    g_window_handle.store(hwnd, std::memory_order_release);
  }

  // Set up the Pigeon API
  BiometricSignatureApi::SetUp(registrar->messenger(), plugin.get());

  registrar->AddPlugin(std::move(plugin));
}

BiometricSignaturePlugin::BiometricSignaturePlugin() {}

BiometricSignaturePlugin::~BiometricSignaturePlugin() {
  if (window_handle_ != nullptr) {
    HWND expected = window_handle_;
    g_window_handle.compare_exchange_strong(expected, nullptr,
                                            std::memory_order_acq_rel);
  }
}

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
      } catch (const std::exception&) {
        response = BiometricAvailability();
        response.set_can_authenticate(false);
        response.set_has_enrolled_biometrics(false);
        response.set_available_biometrics(flutter::EncodableList());
        response.set_reason("Failed to check Windows Hello availability");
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
  } catch (const std::exception&) {
    BiometricAvailability response;
    response.set_can_authenticate(false);
    response.set_has_enrolled_biometrics(false);
    response.set_available_biometrics(flutter::EncodableList());
    response.set_reason("Failed to check Windows Hello availability");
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
  if (!ValidateKeyAlias(key_alias, AliasUse::kCreate, &alias_error)) {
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
      response.set_attestation_error_code(BiometricError::kNotSupported);
      response.set_attestation_error(unsupported);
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

  // Windows Hello does not expose whether a key is TPM-backed, so
  // requireHardwareBacked always fails closed before prompting or touching any
  // existing key.
  if (config != nullptr && config->require_hardware_backed() != nullptr &&
      *config->require_hardware_backed()) {
    KeyCreationResult response;
    response.set_error(
        "Hardware-backed key enforcement is not supported on Windows: "
        "Windows Hello does not expose whether a key is TPM-backed.");
    response.set_code(BiometricError::kNotSupported);
    result(response);
    return;
  }

  const auto alias_marker = AliasMarkerFor(key_alias);
  const auto mutation_key = AliasMutationKeyFor(alias_marker);
  try {
    result = GuardAliasMutation(mutation_key, result);
    if (alias_marker) {
      CurrentAliasIndex().Reserve(*alias_marker);
    }
  } catch (...) {
    KeyCreationResult response;
    response.set_error("Cannot reserve the key alias. Please retry.");
    response.set_code(BiometricError::kNotAvailable);
    result(response);
    return;
  }
  const auto key_name = KeyNameFromAliasMarker(alias_marker);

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
        KeyCredentialManager::RequestCreateAsync(key_name, creation_option);

    async_op.Completed([result, key_format](auto const& op, auto status) {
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
      } catch (const std::exception&) {
        response = KeyCreationResult();
        response.set_error("Failed to create key");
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
  } catch (const std::exception&) {
    KeyCreationResult response;
    response.set_error("Failed to create key");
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
  if (payload.size() > kMaxPayloadBytes) {
    SignatureResult response;
    response.set_error("Payload exceeds maximum allowed size");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  std::vector<uint8_t> payload_bytes(payload.begin(), payload.end());
  CreateSignatureInternal(std::move(payload_bytes), key_alias, config,
                          signature_format, key_format, prompt_message, result);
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
  if (payload.size() > kMaxPayloadBytes) {
    SignatureResult response;
    response.set_error("Payload exceeds maximum allowed size");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  std::vector<uint8_t> payload_bytes(payload);
  CreateSignatureInternal(std::move(payload_bytes), key_alias, config,
                          signature_format, key_format, prompt_message, result);
}

void BiometricSignaturePlugin::CreateSignatureInternal(
    std::vector<uint8_t> payload_bytes, const std::string* key_alias,
    const CreateSignatureConfig* config,
    const SignatureFormat& signature_format, const KeyFormat& key_format,
    const std::string* prompt_message,
    std::function<void(ErrorOr<SignatureResult> reply)> result) {
  auto shared_payload =
      std::make_shared<SensitiveBytes>(std::move(payload_bytes));

  std::string alias_error;
  if (!ValidateKeyAlias(key_alias, AliasUse::kExisting, &alias_error)) {
    WipeBytes(shared_payload->data);
    SignatureResult response;
    response.set_error(alias_error);
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  // Hello always authenticates in an unlocked session, but cannot attest
  // TPM storage, enrollment binding or biometric-only authentication.
  const auto* requirements = config ? config->key_use_requirements() : nullptr;
  if (requirements && (requirements->hardware() || requirements->enrollment() ||
                       requirements->biometric_only())) {
    WipeBytes(shared_payload->data);
    SignatureResult response;
    response.set_error("Stored key does not meet the active policy");
    response.set_code(BiometricError::kNotSupported);
    result(response);
    return;
  }

  const auto key_name = KeyNameFromAliasMarker(AliasMarkerFor(key_alias));

  // Bring Flutter window to foreground so Windows Hello dialog appears properly
  BringWindowToForeground();

  try {
    auto async_op = winrt::Windows::Security::Credentials::
        KeyCredentialManager::OpenAsync(key_name);

    async_op.Completed([result, shared_payload, key_format,
                        signature_format](auto const& op, auto status) {
      SignatureResult response;
      try {
        if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
          auto opened = ReadCredential(op, status);
          if (opened) {
            auto credential = opened->Credential();
            auto data_buffer = std::make_shared<SensitiveBuffer>(
                VectorToIBuffer(shared_payload->data));
            WipeBytes(shared_payload->data);

            auto sign_op = credential.RequestSignAsync(data_buffer->buffer);
            sign_op.Completed([result, data_buffer, credential, key_format,
                               signature_format](auto const& sign_async,
                                                 auto sign_status) {
              ScopeExit wipe_input([&data_buffer]() noexcept {
                data_buffer->Wipe();
              });
              std::vector<uint8_t> signature_bytes;
              std::string signature_formatted;
              ScopeExit wipe_output([&signature_bytes,
                                     &signature_formatted]() noexcept {
                WipeBytes(signature_bytes);
                WipeString(signature_formatted);
              });
              SignatureResult resp;
              try {
                if (sign_status ==
                    winrt::Windows::Foundation::AsyncStatus::Completed) {
                  auto sign_result = sign_async.GetResults();

                  if (sign_result.Status() ==
                      winrt::Windows::Security::Credentials::
                          KeyCredentialStatus::Success) {
                    auto signature_buffer = sign_result.Result();
                    signature_bytes = IBufferToVector(signature_buffer);
                    signature_formatted =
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
              } catch (const std::exception&) {
                resp = SignatureResult();
                resp.set_error("Signing operation failed");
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
            WipeBytes(shared_payload->data);
            response.set_error("Key not found. Please create keys first.");
            response.set_code(BiometricError::kKeyNotFound);
          }
        } else {
          WipeBytes(shared_payload->data);
          response.set_error("Failed to open key");
          response.set_code(BiometricError::kUnknown);
        }
      } catch (const winrt::hresult_error& err) {
        WipeBytes(shared_payload->data);
        response = SignatureResult();
        response.set_error(FormatWinrtError(err, "Failed to open key"));
        response.set_code(BiometricError::kUnknown);
      } catch (const std::exception&) {
        WipeBytes(shared_payload->data);
        response = SignatureResult();
        response.set_error("Failed to open key");
        response.set_code(BiometricError::kUnknown);
      } catch (...) {
        WipeBytes(shared_payload->data);
        response = SignatureResult();
        response.set_error("Failed to open key");
        response.set_code(BiometricError::kUnknown);
      }

      result(response);
    });
  } catch (const winrt::hresult_error& err) {
    WipeBytes(shared_payload->data);
    SignatureResult response;
    response.set_error(FormatWinrtError(err, "Failed to open key"));
    response.set_code(BiometricError::kUnknown);
    result(response);
  } catch (const std::exception&) {
    WipeBytes(shared_payload->data);
    SignatureResult response;
    response.set_error("Failed to open key");
    response.set_code(BiometricError::kUnknown);
    result(response);
  } catch (...) {
    WipeBytes(shared_payload->data);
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
        absent = !ReadCredential(open_async, open_status);
      } catch (...) {
        absent = false;
      }
      done(absent && UntrackAliasMarker(alias_marker));
    });
  } catch (...) {
    done(false);
  }
}

void DeleteSingleKey(const std::wstring& key_name,
                     const std::optional<std::wstring>& alias_marker,
                     const std::wstring& mutation_key,
                     std::function<void(bool deleted)> done) {
  try {
    done = GuardAliasMutation(mutation_key, done);
  } catch (...) {
    done(false);
    return;
  }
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
        done(UntrackAliasMarker(alias_marker));
        return;
      }
      VerifyKeyAbsent(key_name, alias_marker, done);
    });
  } catch (...) {
    VerifyKeyAbsent(key_name, alias_marker, done);
  }
}

}  // namespace

void BiometricSignaturePlugin::DeleteKeys(
    const std::string* key_alias,
    std::function<void(ErrorOr<bool> reply)> result) {
  std::string alias_error;
  if (!ValidateKeyAlias(key_alias, AliasUse::kExisting, &alias_error)) {
    result(FlutterError("invalidInput", alias_error));
    return;
  }

  const auto alias_marker = AliasMarkerFor(key_alias);
  DeleteSingleKey(KeyNameFromAliasMarker(alias_marker), alias_marker,
                  AliasMutationKeyFor(alias_marker),
                  [result](bool deleted) { result(deleted); });
}

// Helper: sequentially delete keys one at a time, then call the completion.
static void DeleteKeysRecursive(
    std::shared_ptr<std::vector<KeyDeleteTarget>> targets,
    size_t index,
    std::shared_ptr<bool> all_succeeded,
    std::function<void(ErrorOr<bool> reply)> result) {
  try {
    if (index >= targets->size()) {
      result(*all_succeeded);
      return;
    }

    const KeyDeleteTarget target = (*targets)[index];
    DeleteSingleKey(
        target.key_name, target.alias_marker, target.mutation_key,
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
    auto targets = std::make_shared<std::vector<KeyDeleteTarget>>(
        BuildDeleteAllTargets(CurrentAliasIndex().Read()));
    for (auto const& target : *targets) {
      if (!target.alias_marker) {
        continue;
      }
      const auto alias = AliasFromMarker(*target.alias_marker);
      std::string alias_error;
      if (!ValidateKeyAlias(&alias, AliasUse::kExisting, &alias_error)) {
        result(false);
        return;
      }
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
        if (ReadCredential(op, status)) {
          aliases->push_back((*candidates)[index].alias);
        }
      } catch (const winrt::hresult_error& err) {
        result(FlutterError("notAvailable",
                            FormatWinrtError(err, "Failed to list key aliases")));
        return;
      } catch (const std::exception&) {
        result(FlutterError("notAvailable", "Failed to list key aliases"));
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
  } catch (const std::exception&) {
    result(FlutterError("notAvailable", "Failed to list key aliases"));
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
    for (auto const& marker : CurrentAliasIndex().Read()) {
      const auto alias = AliasFromMarker(marker);
      std::string alias_error;
      if (!ValidateKeyAlias(&alias, AliasUse::kExisting, &alias_error)) {
        result(FlutterError("notAvailable",
                            "Invalid Windows Hello alias marker"));
        return;
      }
      candidates->push_back(
          {KeyNameFromAliasMarker(marker), flutter::EncodableValue(alias)});
    }
    CollectAliasesRecursive(candidates, 0,
                            std::make_shared<flutter::EncodableList>(), result);
  } catch (const winrt::hresult_error& err) {
    result(FlutterError("notAvailable",
                        FormatWinrtError(err, "Failed to list key aliases")));
  } catch (const std::exception&) {
    result(FlutterError("notAvailable", "Failed to list key aliases"));
  } catch (...) {
    result(FlutterError("notAvailable", "Failed to list key aliases"));
  }
}

void BiometricSignaturePlugin::GetKeyInfo(
    const std::string* key_alias, bool check_validity,
    const KeyFormat& key_format,
    std::function<void(ErrorOr<KeyInfo> reply)> result) {
  std::string alias_error;
  if (!ValidateKeyAlias(key_alias, AliasUse::kExisting, &alias_error)) {
    result(FlutterError("invalidInput", alias_error));
    return;
  }

  const auto key_name = KeyNameFromAliasMarker(AliasMarkerFor(key_alias));

  try {
    auto async_op =
        winrt::Windows::Security::Credentials::KeyCredentialManager::OpenAsync(
            key_name);

    async_op.Completed([result, key_format, check_validity](auto const& op,
                                                            auto status) {
      try {
        KeyInfo response;
        auto opened = ReadCredential(op, status);
        response.set_exists(opened.has_value());
        if (opened) {
          auto credential = opened->Credential();
          auto public_key_buffer = credential.RetrievePublicKey();
          auto public_key_bytes = IBufferToVector(public_key_buffer);
          auto public_key_formatted =
              FormatPublicKey(public_key_bytes, key_format);
          if (check_validity) {
            response.set_is_valid(true);
          }
          // Windows Hello always authenticates. It doesn't say whether the
          // TPM holds the key, so the security level stays unset.
          response.set_requires_authentication(true);
          response.set_unlocked_device_required(true);
          response.set_key_type(KeyType::kRsa2048);
          response.set_is_hybrid_mode(false);
          response.set_public_key(public_key_formatted);
        }

        result(response);
      } catch (const winrt::hresult_error& err) {
        result(FlutterError("notAvailable",
                            FormatWinrtError(err, "Failed to get key info")));
      } catch (const std::exception&) {
        result(FlutterError("notAvailable", "Failed to get key info"));
      } catch (...) {
        result(FlutterError("notAvailable", "Failed to get key info"));
      }
    });
  } catch (const winrt::hresult_error& err) {
    result(FlutterError("notAvailable",
                        FormatWinrtError(err, "Failed to get key info")));
  } catch (const std::exception&) {
    result(FlutterError("notAvailable", "Failed to get key info"));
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
            if (status != winrt::Windows::Foundation::AsyncStatus::Completed) {
              result(MakeSimplePromptError("Authentication operation failed"));
              return;
            }

            auto open_result = op.GetResults();
            const auto open_status = open_result.Status();
            if (open_status == winrt::Windows::Security::Credentials::
                                   KeyCredentialStatus::SecurityDeviceLocked) {
              SimplePromptResult resp;
              resp.set_success(false);
              resp.set_error("Security device is locked");
              resp.set_code(BiometricError::kLockedOut);
              result(resp);
              return;
            }

            if (open_status == winrt::Windows::Security::Credentials::
                                   KeyCredentialStatus::Success) {
              auto credential = open_result.Credential();
              auto nonce =
                  std::make_shared<SensitiveBytes>(GenerateRandomNonce(32U));
              auto data_buffer = std::make_shared<SensitiveBuffer>(
                  VectorToIBuffer(nonce->data));
              WipeBytes(nonce->data);

              auto sign_op = credential.RequestSignAsync(data_buffer->buffer);
              sign_op.Completed([result, data_buffer](auto const& sign_async,
                                                      auto sign_status) {
                ScopeExit wipe_input([&data_buffer]() noexcept {
                  data_buffer->Wipe();
                });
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
                } catch (const std::exception&) {
                  resp = MakeSimplePromptError("Authentication operation failed");
                } catch (...) {
                  resp = MakeSimplePromptError("Authentication operation failed");
                }

                result(resp);
              });
              return;
            }

            if (open_status != winrt::Windows::Security::Credentials::
                                   KeyCredentialStatus::NotFound) {
              result(MakeSimplePromptError("Authentication operation failed"));
              return;
            }

            // Only create a temporary key when the default key is confirmed
            // absent (NotFound). Guard it so concurrent prompts cannot collide
            // or delete each other's temporary credential.
            std::function<void(ErrorOr<SimplePromptResult>)> temp_done;
            try {
              temp_done = GuardAliasMutation(kTempPromptMutationKey, result);
            } catch (...) {
              result(MakeSimplePromptError(
                  "Authentication operation already in progress"));
              return;
            }

            try {
              auto create_op = winrt::Windows::Security::Credentials::
                  KeyCredentialManager::RequestCreateAsync(
                      kTempPromptKeyName,
                      winrt::Windows::Security::Credentials::
                          KeyCredentialCreationOption::ReplaceExisting);

              create_op.Completed([temp_done](auto const& create_async,
                                              auto create_status) {
                SimplePromptResult resp;
                try {
                  if (create_status ==
                      winrt::Windows::Foundation::AsyncStatus::Completed) {
                    auto create_result = create_async.GetResults();

                    if (create_result.Status() ==
                        winrt::Windows::Security::Credentials::
                            KeyCredentialStatus::Success) {
                      resp.set_success(true);
                      resp.set_code(BiometricError::kSuccess);
                      resp.set_authentication_type(
                          AuthenticationType::kUnknown);
                      try {
                        auto delete_op = winrt::Windows::Security::Credentials::
                            KeyCredentialManager::DeleteAsync(
                                kTempPromptKeyName);
                        delete_op.Completed([temp_done, resp](
                                                auto const& del_async,
                                                auto del_status) {
                          if (del_status == winrt::Windows::Foundation::
                                                AsyncStatus::Completed) {
                            try {
                              del_async.GetResults();
                            } catch (...) {
                              // Best-effort cleanup of temporary credential.
                            }
                          }
                          temp_done(resp);
                        });
                        return;
                      } catch (...) {
                        // Best-effort cleanup of temporary credential.
                        temp_done(resp);
                        return;
                      }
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
                } catch (const std::exception&) {
                  resp = MakeSimplePromptError("Authentication operation failed");
                } catch (...) {
                  resp = MakeSimplePromptError("Authentication operation failed");
                }

                temp_done(resp);
              });
            } catch (const winrt::hresult_error& err) {
              temp_done(MakeSimplePromptError(
                  FormatWinrtError(err, "Authentication operation failed")));
            } catch (...) {
              temp_done(
                  MakeSimplePromptError("Authentication operation failed"));
            }
          } catch (const winrt::hresult_error& err) {
            result(MakeSimplePromptError(
                FormatWinrtError(err, "Authentication operation failed")));
          } catch (const std::exception&) {
            result(MakeSimplePromptError("Authentication operation failed"));
          } catch (...) {
            result(MakeSimplePromptError("Authentication operation failed"));
          }
        });
      } catch (const winrt::hresult_error& err) {
        result(MakeSimplePromptError(
            FormatWinrtError(err, "Failed to check Windows Hello availability")));
      } catch (const std::exception&) {
        result(
            MakeSimplePromptError("Failed to check Windows Hello availability"));
      } catch (...) {
        result(
            MakeSimplePromptError("Failed to check Windows Hello availability"));
      }
    });
  } catch (const winrt::hresult_error& err) {
    result(MakeSimplePromptError(
        FormatWinrtError(err, "Failed to check Windows Hello availability")));
  } catch (const std::exception&) {
    result(MakeSimplePromptError("Failed to check Windows Hello availability"));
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
