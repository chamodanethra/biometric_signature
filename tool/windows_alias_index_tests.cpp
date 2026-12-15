// Run with a C++17 compiler. No Flutter or Windows SDK is required.
// c++ -std=c++17 tool/windows_alias_index_tests.cpp -o /tmp/alias_tests && /tmp/alias_tests
#include "../windows/alias_index.h"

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

}  // namespace
}  // namespace biometric_signature

int main() {
  using namespace biometric_signature;
  ExistingCredentialNamesRoundTrip();
  SettingsRecoveryMergesAndRemovesBothCopies();
  ReadFailureNeverReturnsAPartialInventory();
  FailedRegistrationAndCleanupAreRetryable();
  InFlightCreationProtectsItsMarkerDuringPartialDeletion();
  OnlyNotFoundMeansAbsent();
  std::cout << "Windows alias index tests passed\n";
}
