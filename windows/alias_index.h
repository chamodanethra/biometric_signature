#ifndef BIOMETRIC_SIGNATURE_WINDOWS_ALIAS_INDEX_H_
#define BIOMETRIC_SIGNATURE_WINDOWS_ALIAS_INDEX_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace biometric_signature {

enum class AliasUse { kCreate, kExisting };

inline constexpr size_t kMaxKeyAliasUtf8Bytes = 128U;
inline constexpr size_t kMaxPayloadBytes = 16U * 1024U * 1024U;

inline bool IsUnsafeAliasCodePoint(uint32_t cp) {
  return (cp <= 0x1FU) || (cp >= 0x7FU && cp <= 0x9FU) || cp == 0x061CU ||
         cp == 0x200EU || cp == 0x200FU || (cp >= 0x202AU && cp <= 0x202EU) ||
         (cp >= 0x2066U && cp <= 0x2069U);
}

inline bool IsAliasWhitespace(uint32_t cp) {
  return (cp >= 0x0009U && cp <= 0x000DU) || cp == 0x0020U || cp == 0x0085U ||
         cp == 0x00A0U || cp == 0x1680U || (cp >= 0x2000U && cp <= 0x200AU) ||
         cp == 0x2028U || cp == 0x2029U || cp == 0x202FU || cp == 0x205FU ||
         cp == 0x3000U || cp == 0xFEFFU;
}

inline bool DecodeNextUtf8CodePoint(const std::string& s, size_t* index,
                                    uint32_t* code_point) {
  if (*index >= s.size()) {
    return false;
  }
  const uint8_t b0 = static_cast<uint8_t>(s[*index]);
  if (b0 < 0x80U) {
    *code_point = b0;
    *index += 1U;
    return true;
  }
  if ((b0 & 0xE0U) == 0xC0U) {
    if (b0 < 0xC2U || *index + 1U >= s.size()) {
      return false;
    }
    const uint8_t b1 = static_cast<uint8_t>(s[*index + 1U]);
    if ((b1 & 0xC0U) != 0x80U) {
      return false;
    }
    *code_point = (static_cast<uint32_t>(b0 & 0x1FU) << 6U) |
                  static_cast<uint32_t>(b1 & 0x3FU);
    *index += 2U;
    return true;
  }
  if ((b0 & 0xF0U) == 0xE0U) {
    if (*index + 2U >= s.size()) {
      return false;
    }
    const uint8_t b1 = static_cast<uint8_t>(s[*index + 1U]);
    const uint8_t b2 = static_cast<uint8_t>(s[*index + 2U]);
    if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
      return false;
    }
    const uint32_t cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) |
                        (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
                        static_cast<uint32_t>(b2 & 0x3FU);
    if (cp < 0x0800U || (cp >= 0xD800U && cp <= 0xDFFFU)) {
      return false;
    }
    *code_point = cp;
    *index += 3U;
    return true;
  }
  if ((b0 & 0xF8U) == 0xF0U) {
    if (b0 > 0xF4U || *index + 3U >= s.size()) {
      return false;
    }
    const uint8_t b1 = static_cast<uint8_t>(s[*index + 1U]);
    const uint8_t b2 = static_cast<uint8_t>(s[*index + 2U]);
    const uint8_t b3 = static_cast<uint8_t>(s[*index + 3U]);
    if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U ||
        (b3 & 0xC0U) != 0x80U) {
      return false;
    }
    const uint32_t cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) |
                        (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
                        (static_cast<uint32_t>(b2 & 0x3FU) << 6U) |
                        static_cast<uint32_t>(b3 & 0x3FU);
    if (cp < 0x10000U || cp > 0x10FFFFU) {
      return false;
    }
    *code_point = cp;
    *index += 4U;
    return true;
  }
  return false;
}

inline const char* KeyAliasError(const std::string* alias, AliasUse use) {
  if (!alias) {
    return nullptr;
  }
  if (alias->empty()) {
    return "keyAlias must not be empty; pass null for the default alias";
  }
  if (alias->find('\0') != std::string::npos) {
    return "keyAlias must not contain NUL characters";
  }
  if (use == AliasUse::kCreate) {
    if (alias->size() > kMaxKeyAliasUtf8Bytes) {
      return "keyAlias must be at most 128 UTF-8 bytes";
    }
    bool has_non_whitespace = false;
    size_t i = 0;
    while (i < alias->size()) {
      uint32_t cp = 0;
      if (!DecodeNextUtf8CodePoint(*alias, &i, &cp)) {
        return "keyAlias must be valid UTF-8";
      }
      if (IsUnsafeAliasCodePoint(cp)) {
        return "keyAlias must not contain control or bidirectional override "
               "characters";
      }
      if (cp == '/' || cp == '\\' || cp == '.') {
        return "keyAlias must not contain path separators or dots";
      }
      if (!IsAliasWhitespace(cp)) {
        has_non_whitespace = true;
      }
    }
    if (!has_non_whitespace) {
      return "keyAlias must not be whitespace-only";
    }
  }
  return nullptr;
}

inline const std::wstring kDefaultKeyName = L"BiometricSignatureKey";
inline const std::wstring kTempPromptKeyName = L"BiometricSignatureTemp";

// Internal mutation lock keys that cannot collide with any named alias marker.
inline std::wstring AliasMutationKeyFor(
    const std::optional<std::wstring>& marker) {
  return marker ? L"alias:" + *marker : L"default:";
}
inline const std::wstring kTempPromptMutationKey = L"temp:";

// The original Windows credential namespace stores each UTF-8 byte in one
// wchar_t, including the compiler's char signedness. Keep this exact mapping
// for both lookup and creation (including FailIfExists). Decoding UTF-8 here
// would silently point the same alias at a different Windows Hello key.
inline std::optional<std::wstring> AliasMarkerFor(const std::string* alias) {
  if (!alias) {
    return std::nullopt;
  }
  return std::wstring(alias->begin(), alias->end());
}

inline std::wstring KeyNameFromAliasMarker(
    const std::optional<std::wstring>& marker) {
  return marker ? L"BiometricSignatureKey_" + *marker : kDefaultKeyName;
}

inline std::string AliasFromMarker(const std::wstring& marker) {
  if (marker.empty() || marker.find(L'\0') != std::wstring::npos) {
    throw std::runtime_error("Invalid Windows Hello alias marker");
  }
  std::string alias;
  alias.reserve(marker.size());
  for (wchar_t ch : marker) {
    alias.push_back(static_cast<char>(ch));
  }
  if (KeyAliasError(&alias, AliasUse::kExisting) ||
      AliasMarkerFor(&alias) != marker) {
    throw std::runtime_error("Invalid Windows Hello alias marker");
  }
  return alias;
}

using AliasMarkers = std::set<std::wstring>;

struct KeyDeleteTarget {
  std::wstring key_name;
  std::optional<std::wstring> alias_marker;
  std::wstring mutation_key;
};

// Enumerates every credential owned by the plugin for bulk erasure: the
// default key, any leftover temporary SimplePrompt credential, and all tracked
// named aliases (each under its non-colliding mutation lock key).
inline std::vector<KeyDeleteTarget> BuildDeleteAllTargets(
    const AliasMarkers& markers) {
  std::vector<KeyDeleteTarget> targets;
  targets.reserve(markers.size() + 2U);
  targets.push_back(
      {kDefaultKeyName, std::nullopt, AliasMutationKeyFor(std::nullopt)});
  targets.push_back(
      {kTempPromptKeyName, std::nullopt, kTempPromptMutationKey});
  for (const auto& marker : markers) {
    // Reject invalid/corrupt markers before deleting anything.
    (void)AliasFromMarker(marker);
    targets.push_back(
        {KeyNameFromAliasMarker(marker), marker, AliasMutationKeyFor(marker)});
  }
  return targets;
}

inline const std::wstring kAliasMarkerPrefix = L"BiometricSignatureAlias::";

// HSTRING keys are length-delimited. Never truncate a corrupt marker at a
// NUL and treat its prefix as a different key during listing or bulk deletion.
inline void CollectSettingsAlias(const wchar_t* data, size_t length,
                                 AliasMarkers& markers) {
  const std::wstring_view key(data, length);
  if (key.compare(0, kAliasMarkerPrefix.size(), kAliasMarkerPrefix) != 0) {
    return;
  }
  const auto marker = key.substr(kAliasMarkerPrefix.size());
  if (marker.empty() || marker.find(L'\0') != std::wstring_view::npos) {
    throw std::runtime_error("Invalid Windows Hello alias marker");
  }
  markers.emplace(marker);
}

// A delete must not discard a reservation while the creation prompt is open.
// Only lock the in-process set itself. WinRT can complete on a different thread.
class AliasMutation {
 public:
  explicit AliasMutation(const std::wstring& marker) : marker_(marker) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_.insert(marker_).second) {
      throw std::runtime_error("Alias operation already in progress");
    }
  }
  AliasMutation(const AliasMutation&) = delete;
  AliasMutation& operator=(const AliasMutation&) = delete;
  ~AliasMutation() { Finish(); }

  void Finish() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!marker_.empty()) {
      active_.erase(marker_);
      marker_.clear();
    }
  }

 private:
  std::wstring marker_;
  inline static std::mutex mutex_;
  inline static AliasMarkers active_;
};

template <typename Result>
std::function<void(Result)> GuardAliasMutation(
    const std::wstring& marker, std::function<void(Result)> done) {
  auto mutation = std::make_shared<AliasMutation>(marker);
  return [mutation, done = std::move(done)](Result result) {
    mutation->Finish();
    done(std::move(result));
  };
}

// Only an explicit NotFound is evidence of a stale reservation.
template <typename Operation, typename AsyncStatus>
auto ReadCredential(const Operation& op, AsyncStatus status) {
  using Result = decltype(op.GetResults());
  if (status == AsyncStatus::Completed) {
    auto opened = op.GetResults();
    auto credential_status = opened.Status();
    using Status = decltype(credential_status);
    if (credential_status == Status::Success) {
      return std::optional<Result>{std::move(opened)};
    }
    if (credential_status == Status::NotFound) {
      return std::optional<Result>{};
    }
  }
  throw std::runtime_error("Unable to check the Windows Hello key");
}

// Store operations throw on failure. Missing stores and markers are empty.
struct AliasStore {
  virtual ~AliasStore() = default;
  virtual void Insert(const std::wstring& marker) const = 0;
  virtual void Remove(const std::wstring& marker) const = 0;
  virtual void ReadInto(AliasMarkers& markers) const = 0;
};

struct AliasIndex {
  const AliasStore* settings;  // Only available for packaged applications.
  const AliasStore& registry;

  // Reserve before asking Windows Hello to create or replace the credential.
  // A canceled prompt can leave a harmless stale marker. Listing verifies the
  // credential exists, and deletion treats an absent key as already deleted.
  void Reserve(const std::wstring& marker) const {
    if (marker.empty() || marker.find(L'\0') != std::wstring::npos) {
      throw std::runtime_error("Invalid Windows Hello alias marker");
    }
    if (settings) {
      try {
        settings->Insert(marker);
        return;
      } catch (...) {
        // The registry can persist the reservation during a settings outage.
      }
    }
    registry.Insert(marker);
  }

  // A recovered settings store can coexist with registry fallback entries.
  // Never return a partial inventory if either store failed to read.
  AliasMarkers Read() const {
    AliasMarkers markers;
    if (settings) {
      settings->ReadInto(markers);
    }
    registry.ReadInto(markers);
    return markers;
  }

  bool Remove(const std::wstring& marker) const noexcept {
    if (marker.empty() || marker.find(L'\0') != std::wstring::npos) {
      return false;
    }
    bool success = true;
    if (settings) {
      try {
        settings->Remove(marker);
      } catch (...) {
        success = false;
      }
    }
    try {
      registry.Remove(marker);
    } catch (...) {
      success = false;
    }
    return success;
  }
};

}  // namespace biometric_signature

#endif  // BIOMETRIC_SIGNATURE_WINDOWS_ALIAS_INDEX_H_
