// Run with a C++17 compiler. No Flutter or Windows SDK is required.
// c++ -std=c++17 tool/windows_alias_index_tests.cpp -o /tmp/alias_tests && /tmp/alias_tests
#include "../windows/alias_index.h"

#include <atomic>
#include <cassert>
#include <iostream>
#include <thread>

namespace biometric_signature {
namespace {

struct TestStore final : AliasStore {
  mutable AliasMarkers markers;
  bool fail_insert = false;
  bool fail_read = false;
  bool fail_remove = false;

  void Insert(const std::wstring& marker) const override {
    if (fail_insert) {
      throw std::runtime_error("write denied");
    }
    markers.insert(marker);
  }

  void ReadInto(AliasMarkers& result) const override {
    result.insert(markers.begin(), markers.end());
    if (fail_read) {
      throw std::runtime_error("incomplete enumeration");
    }
  }

  void Remove(const std::wstring& marker) const override {
    if (fail_remove) {
      throw std::runtime_error("delete denied");
    }
    markers.erase(marker);
  }
};

template <typename Action>
void ExpectFailure(Action action) {
  try {
    action();
  } catch (const std::runtime_error&) {
    return;
  }
  assert(false && "Expected a storage error");
}

void ExistingCredentialNamesRoundTrip() {
  assert(KeyNameFromAliasMarker(AliasMarkerFor(nullptr)) ==
         L"BiometricSignatureKey");
  const std::string alias = "caf\xc3\xa9";
  const std::wstring old_marker = {
      L'c', L'a', L'f', static_cast<wchar_t>(static_cast<char>(0xc3)),
      static_cast<wchar_t>(static_cast<char>(0xa9))};
  assert(AliasMarkerFor(&alias) == old_marker);
  assert(KeyNameFromAliasMarker(AliasMarkerFor(&alias)) ==
         L"BiometricSignatureKey_" + old_marker);
  assert(AliasFromMarker(old_marker) == alias);
  const std::string emoji = "\xf0\x9f\x94\x91";
  assert(!KeyAliasError(&emoji, AliasUse::kCreate));
  assert(AliasFromMarker(*AliasMarkerFor(&emoji)) == emoji);
  ExpectFailure([] { AliasFromMarker(L"\u4e00"); });

  const std::string limit(128, 'x');
  const std::string legacy = limit + alias;
  assert(!KeyAliasError(&limit, AliasUse::kCreate));
  assert(KeyAliasError(&legacy, AliasUse::kCreate));
  assert(!KeyAliasError(&legacy, AliasUse::kExisting));
  assert(AliasFromMarker(*AliasMarkerFor(&legacy)) == legacy);
  const std::string empty;
  const std::string nul("a\0b", 3);
  assert(KeyAliasError(&empty, AliasUse::kExisting));
  assert(KeyAliasError(&nul, AliasUse::kExisting));

  // "__default__" stays valid as a distinct named alias, separate from nullptr.
  const std::string dunder_default = "__default__";
  assert(!KeyAliasError(&dunder_default, AliasUse::kCreate));
  assert(!KeyAliasError(&dunder_default, AliasUse::kExisting));
  assert(KeyNameFromAliasMarker(AliasMarkerFor(&dunder_default)) ==
         L"BiometricSignatureKey___default__");
  assert(KeyNameFromAliasMarker(AliasMarkerFor(nullptr)) !=
         KeyNameFromAliasMarker(AliasMarkerFor(&dunder_default)));
  assert(AliasFromMarker(*AliasMarkerFor(&dunder_default)) == dunder_default);
}

void CreateAliasValidationMatchesCrossPlatformContract() {
  const std::string valid_cases[] = {"primary-key", "user_1:device",
                                     "__default__", "caf\xc3\xa9",
                                     "\xf0\x9f\x94\x91"};
  for (const auto& alias : valid_cases) {
    assert(!KeyAliasError(&alias, AliasUse::kCreate));
    assert(!KeyAliasError(&alias, AliasUse::kExisting));
  }

  // Whitespace-only aliases.
  const std::string whitespace_cases[] = {
      " ", "   \t\r\n  ", "\xc2\xa0", "\xe3\x80\x80", "\xef\xbb\xbf"};
  for (const auto& alias : whitespace_cases) {
    assert(KeyAliasError(&alias, AliasUse::kCreate));
  }

  // ASCII controls, C1 controls, and Unicode bidirectional overrides.
  const std::string unsafe_cases[] = {
      std::string("\x01", 1),
      std::string("a\x1f" "b", 3),
      "a\nb",
      "a\rb",
      "a\x7f" "b",
      "\xc2\x80",
      "\xc2\x85",
      "\xc2\x9f",
      "\xd8\x9c",  // U+061C
      "\xe2\x80\x8e",  // U+200E
      "\xe2\x80\x8f",  // U+200F
      "\xe2\x80\xaa",  // U+202A
      "\xe2\x80\xae",  // U+202E
      "\xe2\x81\xa6",  // U+2066
      "\xe2\x81\xa9",  // U+2069
  };
  for (const auto& alias : unsafe_cases) {
    assert(KeyAliasError(&alias, AliasUse::kCreate));
    // Legacy keys with these characters remain readable/deletable.
    assert(!KeyAliasError(&alias, AliasUse::kExisting));
  }

  // Path separators and dots.
  const std::string path_cases[] = {"a/b", "a\\b", ".", "..", "a.b", "../x"};
  for (const auto& alias : path_cases) {
    assert(KeyAliasError(&alias, AliasUse::kCreate));
    assert(!KeyAliasError(&alias, AliasUse::kExisting));
  }

  // Invalid UTF-8 rejected on create.
  const std::string invalid_utf8[] = {"\xff", "\xc0\xaf", "\xed\xa0\x80"};
  for (const auto& alias : invalid_utf8) {
    assert(KeyAliasError(&alias, AliasUse::kCreate));
  }

  // Payload cap constant matches cross-platform 16 MiB limit.
  assert(kMaxPayloadBytes == 16U * 1024U * 1024U);
}

void EmbeddedNulAndEmptyMarkersAreRejected() {
  TestStore settings, registry;
  const AliasIndex index{&settings, registry};
  const std::wstring nul_marker(L"abc\0def", 7);
  const std::wstring empty_marker;

  AliasMarkers collected;
  const auto read_setting = [&](const std::wstring& key) {
    CollectSettingsAlias(key.c_str(), key.size(), collected);
  };
  read_setting(L"other-app-setting");
  read_setting(kAliasMarkerPrefix + L"__default__");
  ExpectFailure([&] { read_setting(kAliasMarkerPrefix + nul_marker); });
  ExpectFailure([&] { read_setting(kAliasMarkerPrefix); });
  assert(collected == AliasMarkers{L"__default__"});

  registry.markers.insert(L"abc");
  registry.markers.insert(L"keep");
  settings.markers.insert(L"abc");

  ExpectFailure([&] { AliasFromMarker(nul_marker); });
  ExpectFailure([&] { AliasFromMarker(empty_marker); });
  ExpectFailure([&] { index.Reserve(nul_marker); });
  ExpectFailure([&] { index.Reserve(empty_marker); });
  assert(!index.Remove(nul_marker));
  assert(!index.Remove(empty_marker));
  // Prefix-matching "abc" must not be deleted by embedded-NUL marker "abc\0def".
  assert(registry.markers.count(L"abc") == 1U);
  assert(registry.markers.count(L"keep") == 1U);
  assert(settings.markers.count(L"abc") == 1U);
}

void DefaultAndTempMutationSentinelsDoNotCollideAndLockConcurrently() {
  const auto default_key = AliasMutationKeyFor(std::nullopt);
  const std::string dunder_default = "__default__";
  const auto dunder_key = AliasMutationKeyFor(AliasMarkerFor(&dunder_default));
  const std::string literal_default = "default:";
  const auto literal_key = AliasMutationKeyFor(AliasMarkerFor(&literal_default));
  assert(default_key != dunder_key);
  assert(default_key != literal_key);
  assert(default_key != kTempPromptMutationKey);
  assert(dunder_key != kTempPromptMutationKey);

  std::function<void(bool)> done = [](bool) {};
  std::atomic<int> acquired{0};
  std::atomic<int> rejected{0};
  std::atomic<bool> go{false};
  std::atomic<bool> release{false};

  auto worker = [&] {
    while (!go.load(std::memory_order_acquire)) {
      std::this_thread::yield();
    }
    try {
      auto guard = GuardAliasMutation(default_key, done);
      acquired.fetch_add(1, std::memory_order_relaxed);
      while (!release.load(std::memory_order_acquire)) {
        std::this_thread::yield();
      }
      guard(true);
    } catch (const std::runtime_error&) {
      rejected.fetch_add(1, std::memory_order_relaxed);
    }
  };

  std::thread t1(worker);
  std::thread t2(worker);
  go.store(true, std::memory_order_release);
  // Release both workers even if the lock regresses and both acquire it.
  while (acquired.load() + rejected.load() < 2) {
    std::this_thread::yield();
  }
  release.store(true, std::memory_order_release);
  t1.join();
  t2.join();

  assert(acquired.load() == 1);
  assert(rejected.load() == 1);
  // After release, the default key sentinel can be acquired again.
  GuardAliasMutation(default_key, done)(true);
}

void SettingsRecoveryMergesAndRemovesBothCopies() {
  TestStore settings, registry;
  const AliasIndex index{&settings, registry};
  index.Reserve(L"one");
  settings.fail_insert = true;
  index.Reserve(L"two");
  index.Reserve(L"three");
  settings.fail_insert = false;
  index.Reserve(L"three");
  assert(index.Read() == AliasMarkers({L"one", L"two", L"three"}));

  assert(index.Remove(L"three"));
  assert(!settings.markers.count(L"three"));
  assert(!registry.markers.count(L"three"));
  assert(index.Remove(L"two"));
  assert(index.Read() == AliasMarkers{L"one"});
}

void ReadFailureNeverReturnsAPartialInventory() {
  TestStore settings, registry;
  const AliasIndex packaged{&settings, registry};
  const AliasIndex unpackaged{nullptr, registry};
  assert(unpackaged.Read().empty());
  packaged.Reserve(L"normal");
  unpackaged.Reserve(L"fallback");
  registry.fail_read = true;
  ExpectFailure([&] { unpackaged.Read(); });
  ExpectFailure([&] { packaged.Read(); });
  registry.fail_read = false;
  settings.fail_read = true;
  ExpectFailure([&] { packaged.Read(); });
  assert(unpackaged.Read() == AliasMarkers{L"fallback"});
  settings.fail_read = false;
  assert(packaged.Read() == AliasMarkers({L"normal", L"fallback"}));
}

void FailedRegistrationAndCleanupAreRetryable() {
  TestStore settings, registry;
  const AliasIndex index{&settings, registry};
  settings.fail_insert = registry.fail_insert = true;
  ExpectFailure([&] { index.Reserve(L"new"); });
  ExpectFailure([&] { AliasIndex{nullptr, registry}.Reserve(L"new"); });
  assert(index.Read().empty());

  registry.fail_insert = false;
  index.Reserve(L"new");
  assert(registry.markers.count(L"new"));
  settings.fail_insert = false;
  index.Reserve(L"new");
  settings.fail_remove = true;
  assert(!index.Remove(L"new"));
  assert(registry.markers.empty());
  assert(index.Read() == AliasMarkers{L"new"});
  settings.fail_remove = false;
  assert(index.Remove(L"new"));
  assert(index.Read().empty());

  // A canceled creation can leave a reservation without a credential.
  // Once Windows Hello confirms absence, cleanup remains idempotent.
  index.Reserve(L"canceled");
  assert(index.Remove(L"canceled"));
  assert(index.Remove(L"canceled"));
  assert(index.Read().empty());
}

void InFlightCreationProtectsItsMarkerDuringPartialDeletion() {
  TestStore registry;
  const AliasIndex index{nullptr, registry};
  std::function<void(bool)> done = [](bool success) { assert(success); };
  auto creating = GuardAliasMutation(L"busy", done);
  index.Reserve(L"busy");
  index.Reserve(L"other");

  ExpectFailure([&] { GuardAliasMutation(L"busy", done); });
  auto deleting = GuardAliasMutation(L"other", done);
  deleting(index.Remove(L"other"));
  assert(index.Read() == AliasMarkers{L"busy"});
  std::thread completion(creating, true);
  completion.join();

  auto retry = GuardAliasMutation(L"busy", done);
  retry(index.Remove(L"busy"));
  assert(index.Read().empty());

  // If setup throws before a WinRT callback can be installed, destruction
  // releases the reservation lock and a subsequent operation can retry.
  registry.fail_insert = true;
  ExpectFailure([&] {
    auto pending = GuardAliasMutation(L"retry", done);
    index.Reserve(L"retry");
  });
  GuardAliasMutation(L"retry", done)(true);
}

enum class AsyncState { Completed, Error, Canceled };
enum class KeyState { Success, NotFound, SecurityDeviceLocked };

struct OpenProbe {
  KeyState state;
  OpenProbe GetResults() const { return *this; }
  KeyState Status() const { return state; }
};

void OnlyNotFoundMeansAbsent() {
  const OpenProbe present{KeyState::Success};
  const OpenProbe missing{KeyState::NotFound};
  const OpenProbe locked{KeyState::SecurityDeviceLocked};
  assert(ReadCredential(present, AsyncState::Completed));
  assert(!ReadCredential(missing, AsyncState::Completed));
  ExpectFailure([&] { ReadCredential(locked, AsyncState::Completed); });
  ExpectFailure([&] { ReadCredential(missing, AsyncState::Error); });
  ExpectFailure([&] { ReadCredential(missing, AsyncState::Canceled); });
}

void DeleteAllTargetsIncludeTempDefaultAndNamedAliases() {
  const std::string dunder_default = "__default__";
  const auto dunder_marker = *AliasMarkerFor(&dunder_default);
  const AliasMarkers markers{L"alice", dunder_marker};

  const auto targets = BuildDeleteAllTargets(markers);
  assert(targets.size() == 4U);

  assert(targets[0].key_name == kDefaultKeyName);
  assert(!targets[0].alias_marker.has_value());
  assert(targets[0].mutation_key == AliasMutationKeyFor(std::nullopt));

  assert(targets[1].key_name == kTempPromptKeyName);
  assert(!targets[1].alias_marker.has_value());
  assert(targets[1].mutation_key == kTempPromptMutationKey);
  assert(targets[1].mutation_key != targets[0].mutation_key);

  assert(targets[2].key_name == L"BiometricSignatureKey___default__");
  assert(targets[2].alias_marker == dunder_marker);
  assert(targets[2].mutation_key == AliasMutationKeyFor(dunder_marker));

  assert(targets[3].key_name == L"BiometricSignatureKey_alice");
  assert(targets[3].alias_marker == std::wstring(L"alice"));
  assert(targets[3].mutation_key == AliasMutationKeyFor(L"alice"));

  // Empty marker inventory still deletes default and any leftover temp key.
  const auto base_targets = BuildDeleteAllTargets({});
  assert(base_targets.size() == 2U);
  assert(base_targets[0].key_name == kDefaultKeyName);
  assert(base_targets[1].key_name == kTempPromptKeyName);
  assert(base_targets[1].mutation_key == kTempPromptMutationKey);

  // Corrupt markers abort target construction before any deletion runs.
  ExpectFailure([] { (void)BuildDeleteAllTargets({std::wstring(L"a\0b", 3)}); });
  ExpectFailure([] { (void)BuildDeleteAllTargets({L""}); });
}

}  // namespace
}  // namespace biometric_signature

int main() {
  using namespace biometric_signature;
  ExistingCredentialNamesRoundTrip();
  CreateAliasValidationMatchesCrossPlatformContract();
  EmbeddedNulAndEmptyMarkersAreRejected();
  DefaultAndTempMutationSentinelsDoNotCollideAndLockConcurrently();
  SettingsRecoveryMergesAndRemovesBothCopies();
  ReadFailureNeverReturnsAPartialInventory();
  FailedRegistrationAndCleanupAreRetryable();
  InFlightCreationProtectsItsMarkerDuringPartialDeletion();
  OnlyNotFoundMeansAbsent();
  DeleteAllTargetsIncludeTempDefaultAndNamedAliases();
  std::cout << "Windows alias index tests passed\n";
}
