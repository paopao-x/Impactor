# `plumesign sign --required-app-groups`

`--required-app-groups <JSON_FILE>` adds a strict App Groups preflight to
`plumesign sign`. Without the flag `plumesign` keeps its existing behavior.

## Contract

The JSON file is an object mapping **FINAL Bundle ID** to the **exact App Group
identifiers** that must be present in the provisioning profile used for that
bundle:

```json
{
  "app.paopao.video": ["group.com.paopao.video"],
  "app.paopao.video.ShareExtension": ["group.com.paopao.video"]
}
```

- Bundle IDs are matched exactly after `--custom-identifier` rewriting. They
  must exist in the package as an `App` or `AppExtension` bundle.
- App Group names are matched exactly. No team ID is appended and no name is
  rewritten.
- Every requested target is validated. A target with an empty array is still
  required to exist in the package.

## Validation

Before any bundle is signed, `plumesign` verifies for every requested target:

1. a provisioning profile exists for that exact Bundle ID (imported profiles
   are selected by exact `application-identifier`; there is no first-profile
   fallback);
2. the profile has not expired;
3. if `--udid` is supplied without `--register-and-install`, the profile covers
   that device UDID (or has `ProvisionsAllDevices`); and
4. `com.apple.security.application-groups` in the profile contains every
   requested App Group.

Failures report the Bundle ID and the missing group(s), for example:

```
App Groups preflight failed:
  - app.paopao.video: missing required App Group(s): group.com.paopao.video
  - app.paopao.video.ShareExtension: provisioning profile does not include device UDID 00008140-...
```

`--udid` is only used for this preflight when `--required-app-groups` is set
and `--register-and-install` is not used (the strict SignInstall flow). With
`--register-and-install`, the existing device-registration flow runs before the
profile is requested.

For Apple ID signing the profile is the one Apple returns for the exact App ID.
Targets listed in the file are treated as read-only in the developer portal:
`plumesign` does not create the App ID, change its capabilities, or create,
rename, suffix, or assign App Groups. If the App ID is missing or a group is
absent, create the App ID / add the group in the Apple Developer portal and
retry. Bundles not listed in the file keep the existing auto-assignment
behavior.

## Imported profile flow

With `--pem` the flag also requires at least one `--provision`. `--provision` is
repeatable and still accepts a single path:

```sh
plumesign sign --package App.ipa --pem cert.pem key.pem \
  --provision app.mobileprovision \
  --provision ShareExtension.mobileprovision \
  --required-app-groups groups.json \
  -o signed.ipa
```

Each requested target selects its profile by exact `application-identifier`;
there is no first-profile fallback. Supply one profile per exact Bundle ID, or
the preflight fails clearly as described above.

## `--apple-id`

`--apple-id` is a boolean switch in this CLI. It takes no value; the active
Apple account is selected separately (`plumesign account switch <apple-id>`).
Callers must pass `--apple-id` without a following account value.
