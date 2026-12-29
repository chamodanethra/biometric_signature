# Builds the plugin's X-Wing core (DecryptionAlgorithm.xWing) for Android, as
# libbiometric_signature_xwing.so. XWingNative.kt loads it on first use.
#
# An app that wants portable X-Wing sets
# `biometricSignature.xwing=true` in its gradle.properties (see ../../../build.gradle).

cmake_minimum_required(VERSION 3.10)
project(biometric_signature_xwing LANGUAGES C)

# The core is shared with iOS and macOS. It lives in the iOS source tree
# because a Swift package can't reach outside its own directory; a CMake build
# can.
get_filename_component(BSIG_XWING_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../../../../ios/biometric_signature/Sources/biometric_signature_xwing"
  ABSOLUTE)
if(NOT EXISTS "${BSIG_XWING_DIR}/bsig_xwing.c")
  message(FATAL_ERROR
    "biometric_signature: the X-Wing sources are missing from ${BSIG_XWING_DIR}. "
    "They are part of the plugin package (its ios/ directory); restore them, or "
    "set biometricSignature.xwing=false in gradle.properties to build without "
    "X-Wing decryption keys.")
endif()

# One translation unit: bsig_xwing_jni.c includes the core, which includes
# mlkem-native. With hidden visibility the library then exports the JNI
# functions and nothing else.
add_library(biometric_signature_xwing SHARED bsig_xwing_jni.c)

target_include_directories(biometric_signature_xwing PRIVATE
  "${BSIG_XWING_DIR}"
  # mlkem-native's sources include their configuration by bare file name.
  "${BSIG_XWING_DIR}/mlkem_native")

set_target_properties(biometric_signature_xwing PROPERTIES
  C_STANDARD 99
  C_VISIBILITY_PRESET hidden
  # 16 KB pages (required from Android 15 on): the default from NDK r28, an
  # opt-in in r27, and unknown to older ones, which is why the linker is told
  # directly. Harmless on devices with 4 KB pages.
  # Explicit hardening flags keep behavior consistent across NDK versions.
  LINK_FLAGS "-Wl,-z,max-page-size=16384 -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,--exclude-libs,ALL")

# Also in debug builds: cryptography shouldn't run unoptimized.
target_compile_definitions(biometric_signature_xwing PRIVATE _FORTIFY_SOURCE=2)
target_compile_options(biometric_signature_xwing PRIVATE -O2 -fstack-protector-strong)
