### Changed

- **The mobile release files are named after the client and split per ABI.** A
  release attaches `openidx-client-android-<abi>-<tag>.apk` for `arm64-v8a`,
  `armeabi-v7a` and `x86_64`, and `openidx-client-ios-<tag>-unsigned.ipa`. When
  the upload key is configured it also attaches an `.aab` for Google Play.
  Without it the APK names end in `-debugsigned`, as before.

### Fixed

- **The iOS build declares why it uses the camera and Face ID.** Without these
  descriptions iOS ends the app when it opens the QR scanner.

### Upgrade notes

- Links to `openidx-agent-android*.apk` no longer resolve on new releases. Use
  `openidx-client-android-arm64-v8a.apk` (`-arm64-v8a-debugsigned.apk` without
  the upload key), or the file for your ABI.
