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
#include <functional>
#include <iomanip>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <variant>
#include <vector>


// Base64 encoding utility
#include <wincrypt.h>
#pragma comment(lib, "crypt32.lib")

namespace biometric_signature {

namespace {

// Default key name for Windows Hello credential
const std::wstring kDefaultKeyName = L"BiometricSignatureKey";

// Windows Hello can't enumerate keys, so every named alias with a key is
// recorded in the app's local settings as kAliasMarkerPrefix + alias (its
// "marker"). The default key gets no marker: it is always checked directly.
// Releases before 13.3.0 also recorded the default key, as "__default__",
// which collided with a named alias of that name. Such a marker is now read
// as the named alias "__default__", whose key won't exist if the marker was
// written for the default key, so it is harmless.
const std::wstring kAliasMarkerPrefix = L"BiometricSignatureAlias::";

// Compute the Windows Hello key name from an optional alias
std::wstring KeyNameForAlias(const std::string* key_alias) {
  if (key_alias == nullptr || key_alias->empty()) {
    return kDefaultKeyName;
  }
  std::wstring wide_alias(key_alias->begin(), key_alias->end());
  return L"BiometricSignatureKey_" + wide_alias;
}

// The marker of a named alias; none for the default alias (null or empty,
// as in KeyNameForAlias).
std::optional<std::wstring> AliasMarkerFor(const std::string* key_alias) {
  if (key_alias == nullptr || key_alias->empty()) {
    return std::nullopt;
  }
  return std::wstring(key_alias->begin(), key_alias->end());
}

// The key name of the named alias a marker stands for.
std::wstring KeyNameFromAliasMarker(const std::wstring& marker) {
  return L"BiometricSignatureKey_" + marker;
}

// The named alias a marker stands for. Inverse of AliasMarkerFor, which
// widens the alias byte by byte.
std::string AliasFromMarker(const std::wstring& marker) {
  std::string alias;
  alias.reserve(marker.size());
  for (wchar_t c : marker) {
    alias.push_back(static_cast<char>(c));
  }
  return alias;
}

void TrackAliasMarker(const std::wstring& marker) {
  auto values = winrt::Windows::Storage::ApplicationData::Current()
          .LocalSettings()
          .Values();
  values.Insert(winrt::hstring(kAliasMarkerPrefix + marker), winrt::box_value(true));
}

void UntrackAliasMarker(const std::wstring& marker) {
  auto values = winrt::Windows::Storage::ApplicationData::Current()
          .LocalSettings()
          .Values();
  values.TryRemove(winrt::hstring(kAliasMarkerPrefix + marker));
}

// Markers of every named alias that may have a key, sorted.
std::vector<std::wstring> TrackedAliasMarkers() {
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
}

// The default key's name plus that of every tracked named alias.
std::vector<std::wstring> TrackedKeyNames() {
  std::set<std::wstring> key_names;
  key_names.insert(kDefaultKeyName);
  for (auto const& marker : TrackedAliasMarkers()) {
    key_names.insert(KeyNameFromAliasMarker(marker));
  }
  return std::vector<std::wstring>(key_names.begin(), key_names.end());
}

void ClearTrackedAliasMarkers() {
  auto values = winrt::Windows::Storage::ApplicationData::Current()
          .LocalSettings()
          .Values();

  std::vector<winrt::hstring> keys_to_remove;
  for (auto const& entry : values) {
    std::wstring key(entry.Key().c_str());
    if (key.rfind(kAliasMarkerPrefix, 0) == 0) {
      keys_to_remove.push_back(entry.Key());
    }
  }

  for (auto const& key : keys_to_remove) {
    values.TryRemove(key);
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

  auto async_op = winrt::Windows::Security::Credentials::KeyCredentialManager::
      IsSupportedAsync();

  async_op.Completed([result](auto const &op, auto status) {
    BiometricAvailability response;

    if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
      bool is_supported = op.GetResults();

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

    result(response);
  });
}

void BiometricSignaturePlugin::CreateKeys(
    const std::string *key_alias, const CreateKeysConfig *config,
    const KeyFormat &key_format, const std::string *prompt_message,
    std::function<void(ErrorOr<KeyCreationResult> reply)> result) {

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
    const auto &challenge = *config->attestation_challenge();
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

  // Bring Flutter window to foreground so Windows Hello dialog appears properly
  BringWindowToForeground();

  std::wstring key_name = KeyNameForAlias(key_alias);
  std::optional<std::wstring> alias_marker = AliasMarkerFor(key_alias);

  // Determine creation option based on failIfExists
  bool fail_if_exists = (config != nullptr && config->fail_if_exists() != nullptr && *config->fail_if_exists());

  auto creation_option = fail_if_exists
      ? winrt::Windows::Security::Credentials::KeyCredentialCreationOption::FailIfExists
      : winrt::Windows::Security::Credentials::KeyCredentialCreationOption::ReplaceExisting;

  auto async_op = winrt::Windows::Security::Credentials::KeyCredentialManager::
      RequestCreateAsync(key_name, creation_option);

  async_op.Completed([result, key_format, fail_if_exists, alias_marker](auto const &op, auto status) {
    KeyCreationResult response;

    if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
      auto create_result = op.GetResults();

      if (create_result.Status() ==
          winrt::Windows::Security::Credentials::KeyCredentialStatus::Success) {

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
        if (alias_marker) {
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

    result(response);
  });
}

void BiometricSignaturePlugin::CreateSignature(
    const std::string &payload, const std::string *key_alias,
    const CreateSignatureConfig *config,
    const SignatureFormat &signature_format, const KeyFormat &key_format,
    const std::string *prompt_message,
    std::function<void(ErrorOr<SignatureResult> reply)> result) {

  if (payload.empty()) {
    SignatureResult response;
    response.set_error("Payload is required");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  std::vector<uint8_t> payload_bytes(payload.begin(), payload.end());
  CreateSignatureInternal(payload_bytes, key_alias, config, signature_format, key_format, prompt_message, result);
}

void BiometricSignaturePlugin::CreateSignatureFromBytes(
    const std::vector<uint8_t> &payload, const std::string *key_alias,
    const CreateSignatureConfig *config,
    const SignatureFormat &signature_format, const KeyFormat &key_format,
    const std::string *prompt_message,
    std::function<void(ErrorOr<SignatureResult> reply)> result) {

  if (payload.empty()) {
    SignatureResult response;
    response.set_error("Payload is required");
    response.set_code(BiometricError::kInvalidInput);
    result(response);
    return;
  }

  CreateSignatureInternal(payload, key_alias, config, signature_format, key_format, prompt_message, result);
}

void BiometricSignaturePlugin::CreateSignatureInternal(
    const std::vector<uint8_t> &payload_bytes, const std::string *key_alias,
    const CreateSignatureConfig *config,
    const SignatureFormat &signature_format, const KeyFormat &key_format,
    const std::string *prompt_message,
    std::function<void(ErrorOr<SignatureResult> reply)> result) {

  // Bring Flutter window to foreground so Windows Hello dialog appears properly
  BringWindowToForeground();

  std::wstring key_name = KeyNameForAlias(key_alias);

  auto async_op =
      winrt::Windows::Security::Credentials::KeyCredentialManager::OpenAsync(
          key_name);

  async_op.Completed([result, payload_bytes, key_format,
                      signature_format](auto const &op, auto status) {
    SignatureResult response;

    if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
      auto open_result = op.GetResults();

      if (open_result.Status() ==
          winrt::Windows::Security::Credentials::KeyCredentialStatus::Success) {

        auto credential = open_result.Credential();
        auto data_buffer = VectorToIBuffer(payload_bytes);

        auto sign_op = credential.RequestSignAsync(data_buffer);
        sign_op.Completed([result, credential, key_format, signature_format](
                              auto const &sign_async, auto sign_status) {
          SignatureResult resp;

          if (sign_status ==
              winrt::Windows::Foundation::AsyncStatus::Completed) {
            auto sign_result = sign_async.GetResults();

            if (sign_result.Status() == winrt::Windows::Security::Credentials::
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
              case winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  UserCanceled:
                error_msg = "User canceled the operation";
                error_code = BiometricError::kUserCanceled;
                break;
              case winrt::Windows::Security::Credentials::KeyCredentialStatus::
                  SecurityDeviceLocked:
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

          result(resp);
        });
        return; // Don't call result here, the nested callback will
      } else {
        response.set_error("Key not found. Please create keys first.");
        response.set_code(BiometricError::kKeyNotFound);
      }
    } else {
      response.set_error("Failed to open key");
      response.set_code(BiometricError::kUnknown);
    }

    result(response);
  });
}

void BiometricSignaturePlugin::DeleteKeys(
    const std::string *key_alias,
  std::function<void(ErrorOr<bool> reply)> result) {

  std::wstring key_name = KeyNameForAlias(key_alias);
  std::optional<std::wstring> alias_marker = AliasMarkerFor(key_alias);

  auto async_op =
      winrt::Windows::Security::Credentials::KeyCredentialManager::DeleteAsync(
          key_name);

  async_op.Completed([result, alias_marker](auto const &op, auto status) {
    if (alias_marker) {
      UntrackAliasMarker(*alias_marker);
    }
    result(true); // Return true even if key didn't exist
  });
}

// Helper: recursively delete keys one at a time, then call the completion.
static void DeleteKeysRecursive(
    std::shared_ptr<std::vector<std::wstring>> key_names,
    size_t index,
    std::function<void(ErrorOr<bool> reply)> result) {

  if (index >= key_names->size()) {
    // All keys deleted
    ClearTrackedAliasMarkers();
    result(true);
    return;
  }

  auto op = winrt::Windows::Security::Credentials::KeyCredentialManager::DeleteAsync(
          (*key_names)[index]);

  op.Completed([key_names, index, result](auto const& /*op*/, auto /*status*/) {
    DeleteKeysRecursive(key_names, index + 1, result);
  });
}

void BiometricSignaturePlugin::DeleteAllKeys(
    std::function<void(ErrorOr<bool> reply)> result) {

  auto key_names = std::make_shared<std::vector<std::wstring>>(TrackedKeyNames());

  if (key_names->empty()) {
    ClearTrackedAliasMarkers();
    result(true);
    return;
  }

  DeleteKeysRecursive(key_names, 0, result);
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

  if (index >= candidates->size()) {
    result(*aliases);
    return;
  }

  auto async_op =
      winrt::Windows::Security::Credentials::KeyCredentialManager::OpenAsync(
          (*candidates)[index].key_name);

  async_op.Completed([candidates, index, aliases, result](auto const &op,
                                                          auto status) {
    if (status == winrt::Windows::Foundation::AsyncStatus::Completed &&
        op.GetResults().Status() ==
            winrt::Windows::Security::Credentials::KeyCredentialStatus::Success) {
      aliases->push_back((*candidates)[index].alias);
    }
    CollectAliasesRecursive(candidates, index + 1, aliases, result);
  });
}

void BiometricSignaturePlugin::ListKeyAliases(
    std::function<void(ErrorOr<flutter::EncodableList> reply)> result) {

  // The default key first, as null, then the tracked named aliases in order.
  auto candidates = std::make_shared<std::vector<AliasCandidate>>();
  candidates->push_back({kDefaultKeyName, flutter::EncodableValue()});
  for (auto const& marker : TrackedAliasMarkers()) {
    candidates->push_back({KeyNameFromAliasMarker(marker),
                           flutter::EncodableValue(AliasFromMarker(marker))});
  }
  CollectAliasesRecursive(candidates, 0,
                          std::make_shared<flutter::EncodableList>(), result);
}

void BiometricSignaturePlugin::GetKeyInfo(
    const std::string *key_alias, bool check_validity,
    const KeyFormat &key_format,
    std::function<void(ErrorOr<KeyInfo> reply)> result) {

  std::wstring key_name = KeyNameForAlias(key_alias);

  auto async_op =
      winrt::Windows::Security::Credentials::KeyCredentialManager::OpenAsync(
          key_name);

  async_op.Completed([result, key_format, check_validity](auto const &op,
                                                          auto status) {
    KeyInfo response;

    if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
      auto open_result = op.GetResults();

      if (open_result.Status() ==
          winrt::Windows::Security::Credentials::KeyCredentialStatus::Success) {

        auto credential = open_result.Credential();
        auto public_key_buffer = credential.RetrievePublicKey();
        auto public_key_bytes = IBufferToVector(public_key_buffer);
        auto public_key_formatted =
            FormatPublicKey(public_key_bytes, key_format);

        response.set_exists(true);
        if (check_validity) {
          response.set_is_valid(true);
        }
        // Windows Hello always authenticates. It doesn't say whether the TPM
        // holds the key, so the security level stays unset.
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
  });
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

void BiometricSignaturePlugin::SimplePrompt(
    const std::string &prompt_message, const SimplePromptConfig *config,
    std::function<void(ErrorOr<SimplePromptResult> reply)> result) {

  // Bring Flutter window to foreground so Windows Hello dialog appears properly
  BringWindowToForeground();

  // First check if Windows Hello is available
  auto is_supported_op = winrt::Windows::Security::Credentials::
      KeyCredentialManager::IsSupportedAsync();

  is_supported_op.Completed([result, prompt_message](auto const &support_op,
                                                     auto support_status) {
    if (support_status != winrt::Windows::Foundation::AsyncStatus::Completed) {
      SimplePromptResult response;
      response.set_success(false);
      response.set_error("Failed to check Windows Hello availability");
      response.set_code(BiometricError::kUnknown);
      result(response);
      return;
    }

    bool is_supported = support_op.GetResults();
    if (!is_supported) {
      SimplePromptResult response;
      response.set_success(false);
      response.set_error("Windows Hello is not configured on this device");
      response.set_code(BiometricError::kNotAvailable);
      result(response);
      return;
    }

    // Use RequestSignAsync on the default key to trigger authentication
    auto open_op =
        winrt::Windows::Security::Credentials::KeyCredentialManager::OpenAsync(
            kDefaultKeyName);

    open_op.Completed([result, prompt_message](auto const &op, auto status) {
      if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
        auto open_result = op.GetResults();

        if (open_result.Status() == winrt::Windows::Security::Credentials::
                                        KeyCredentialStatus::Success) {
          auto credential = open_result.Credential();
          std::vector<uint8_t> dummy_data = {0x00};
          auto data_buffer = VectorToIBuffer(dummy_data);

          auto sign_op = credential.RequestSignAsync(data_buffer);
          sign_op.Completed([result](auto const &sign_async, auto sign_status) {
            SimplePromptResult resp;

            if (sign_status ==
                winrt::Windows::Foundation::AsyncStatus::Completed) {
              auto sign_result = sign_async.GetResults();

              if (sign_result.Status() ==
                  winrt::Windows::Security::Credentials::KeyCredentialStatus::
                      Success) {
                resp.set_success(true);
                resp.set_code(BiometricError::kSuccess);
                resp.set_authentication_type(AuthenticationType::kUnknown);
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

      create_op.Completed([result](auto const &create_async,
                                   auto create_status) {
        SimplePromptResult resp;

        if (create_status ==
            winrt::Windows::Foundation::AsyncStatus::Completed) {
          auto create_result = create_async.GetResults();

          if (create_result.Status() == winrt::Windows::Security::Credentials::
                                            KeyCredentialStatus::Success) {
            winrt::Windows::Security::Credentials::KeyCredentialManager::
                DeleteAsync(L"BiometricSignatureTemp");

            resp.set_success(true);
            resp.set_code(BiometricError::kSuccess);
            resp.set_authentication_type(AuthenticationType::kUnknown);
          } else {
            resp.set_success(false);
            BiometricError error_code = BiometricError::kUnknown;
            std::string error_msg = "Authentication failed";

            switch (create_result.Status()) {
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

            resp.set_error(error_msg);
            resp.set_code(error_code);
          }
        } else {
          resp.set_success(false);
          resp.set_error("Authentication operation failed or was canceled");
          resp.set_code(BiometricError::kUnknown);
        }

        result(resp);
      });
    });
  });
}

void BiometricSignaturePlugin::IsDeviceLockSet(
    std::function<void(ErrorOr<bool> reply)> result) {
  auto async_op = winrt::Windows::Security::Credentials::KeyCredentialManager::
      IsSupportedAsync();

  async_op.Completed([result](auto const &op, auto status) {
    if (status == winrt::Windows::Foundation::AsyncStatus::Completed) {
      result(op.GetResults());
    } else {
      result(false);
    }
  });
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
