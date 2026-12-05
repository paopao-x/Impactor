use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::SystemTime,
};

use plume_core::MobileProvision;

/// Exact App Group requirements keyed by the final bundle identifier.
pub type RequiredAppGroups = BTreeMap<String, Vec<String>>;

#[derive(Debug, thiserror::Error)]
pub enum RequiredAppGroupsError {
    #[error("could not read required App Groups file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid required App Groups JSON in {path}: {message}")]
    InvalidJson { path: PathBuf, message: String },
    #[error("bundle ID(s) not present in the package: {0}")]
    TargetsNotFound(String),
    #[error("App Groups preflight failed:\n{0}")]
    Profiles(String),
}

/// Load and validate the `--required-app-groups` JSON file.
pub fn load_required_app_groups(path: &Path) -> Result<RequiredAppGroups, RequiredAppGroupsError> {
    let data = std::fs::read(path).map_err(|source| RequiredAppGroupsError::Read {
        path: path.to_path_buf(),
        source,
    })?;

    parse_required_app_groups_json(&data).map_err(|message| RequiredAppGroupsError::InvalidJson {
        path: path.to_path_buf(),
        message,
    })
}

/// Parse the strict App Group contract without normalizing any identifier.
pub fn parse_required_app_groups_json(data: &[u8]) -> Result<RequiredAppGroups, String> {
    let value: serde_json::Value =
        serde_json::from_slice(data).map_err(|error| format!("expected a JSON object: {error}"))?;
    let object = value.as_object().ok_or_else(|| {
        "expected an object mapping final bundle IDs to arrays of exact App Group identifiers"
            .to_string()
    })?;

    if object.is_empty() {
        return Err("the object must contain at least one bundle ID".to_string());
    }

    let mut required = BTreeMap::new();
    for (bundle_id, groups) in object {
        if bundle_id.is_empty() || bundle_id.trim() != bundle_id {
            return Err(format!(
                "bundle ID {bundle_id:?} is empty or has leading/trailing whitespace"
            ));
        }

        let groups = groups.as_array().ok_or_else(|| {
            format!("value for bundle ID {bundle_id:?} must be an array of App Group identifiers")
        })?;

        let mut exact_groups = Vec::with_capacity(groups.len());
        for group in groups {
            let group = group.as_str().ok_or_else(|| {
                format!("App Group entries for bundle ID {bundle_id:?} must be strings")
            })?;
            if group.is_empty() || group.trim() != group {
                return Err(format!(
                    "App Group {group:?} for bundle ID {bundle_id:?} is empty or has leading/trailing whitespace"
                ));
            }
            exact_groups.push(group.to_string());
        }

        required.insert(bundle_id.clone(), exact_groups);
    }

    Ok(required)
}

/// Ensure every requested target exists in the package before contacting Apple.
pub fn validate_targets(
    required: &RequiredAppGroups,
    package_bundle_ids: &[String],
) -> Result<(), RequiredAppGroupsError> {
    let present: BTreeSet<&str> = package_bundle_ids.iter().map(String::as_str).collect();
    let missing: Vec<&str> = required
        .keys()
        .filter(|bundle_id| !present.contains(bundle_id.as_str()))
        .map(String::as_str)
        .collect();

    if missing.is_empty() {
        Ok(())
    } else {
        Err(RequiredAppGroupsError::TargetsNotFound(missing.join(", ")))
    }
}

/// Validate the profiles that will sign every requested target. All targets are
/// checked and every problem is reported together, before any signing starts.
/// When `device_udid` is supplied, each profile must also authorize that device
/// unless it provisions all devices.
pub fn validate_profiles(
    required: &RequiredAppGroups,
    profiles: &[MobileProvision],
    now: SystemTime,
    device_udid: Option<&str>,
) -> Result<(), RequiredAppGroupsError> {
    let mut failures = Vec::new();

    for (bundle_id, groups) in required {
        let profile = profiles
            .iter()
            .find(|profile| profile.bundle_id().as_deref() == Some(bundle_id.as_str()));

        let Some(profile) = profile else {
            failures.push(format!(
                "{bundle_id}: no provisioning profile found for this exact Bundle ID"
            ));
            continue;
        };

        let expiration = *profile.expiration_date();
        if SystemTime::from(expiration) <= now {
            failures.push(format!(
                "{bundle_id}: provisioning profile expired at {}",
                expiration.to_xml_format()
            ));
        }

        if let Some(udid) = device_udid {
            if !profile.covers_device(udid) {
                failures.push(format!(
                    "{bundle_id}: provisioning profile does not include device UDID {udid}"
                ));
            }
        }

        let missing = missing_app_groups(profile, groups);
        if !missing.is_empty() {
            failures.push(format!(
                "{bundle_id}: missing required App Group(s): {}",
                missing.join(", ")
            ));
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(RequiredAppGroupsError::Profiles(failures.join("\n")))
    }
}

/// App Group identifiers present in a profile's entitlements.
pub fn app_groups_in_profile(profile: &MobileProvision) -> Vec<String> {
    profile
        .entitlements()
        .get("com.apple.security.application-groups")
        .and_then(plist::Value::as_array)
        .map(|groups| {
            groups
                .iter()
                .filter_map(plist::Value::as_string)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Required groups absent from the profile. Matching is byte-for-byte; no team
/// suffix or other rewriting is applied.
pub fn missing_app_groups(profile: &MobileProvision, required: &[String]) -> Vec<String> {
    let present: BTreeSet<String> = app_groups_in_profile(profile).into_iter().collect();
    required
        .iter()
        .filter(|group| !present.contains(group.as_str()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn profile_xml(bundle_id: &str, groups: &[&str], expiration: &str) -> String {
        profile_xml_with_devices(bundle_id, groups, expiration, false, None)
    }

    fn profile_xml_with_devices(
        bundle_id: &str,
        groups: &[&str],
        expiration: &str,
        all_devices: bool,
        devices: Option<&[&str]>,
    ) -> String {
        let groups_xml = groups
            .iter()
            .map(|group| format!("<string>{group}</string>"))
            .collect::<String>();
        let all_devices_xml = if all_devices {
            "<key>ProvisionsAllDevices</key><true/>"
        } else {
            ""
        };
        let devices_xml = devices
            .map(|devices| {
                let devices = devices
                    .iter()
                    .map(|device| format!("<string>{device}</string>"))
                    .collect::<String>();
                format!("<key>ProvisionedDevices</key><array>{devices}</array>")
            })
            .unwrap_or_default();
        format!(
            r#"<plist version="1.0"><dict>
<key>ExpirationDate</key><date>{expiration}</date>
{all_devices_xml}{devices_xml}
<key>Entitlements</key><dict>
<key>application-identifier</key><string>TEAMID1234.{bundle_id}</string>
<key>com.apple.security.application-groups</key><array>{groups_xml}</array>
</dict></dict></plist>"#
        )
    }

    fn profile(bundle_id: &str, groups: &[&str], expiration: &str) -> MobileProvision {
        MobileProvision::load_with_bytes(profile_xml(bundle_id, groups, expiration).into_bytes())
            .unwrap()
    }

    fn profile_with_devices(
        bundle_id: &str,
        groups: &[&str],
        expiration: &str,
        all_devices: bool,
        devices: Option<&[&str]>,
    ) -> MobileProvision {
        MobileProvision::load_with_bytes(
            profile_xml_with_devices(bundle_id, groups, expiration, all_devices, devices)
                .into_bytes(),
        )
        .unwrap()
    }

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn parses_exact_final_bundle_ids_and_groups() {
        let required = parse_required_app_groups_json(
            br#"{
                "app.paopao.video": ["group.com.paopao.video"],
                "app.paopao.video.ShareExtension": ["group.com.paopao.video"]
            }"#,
        )
        .unwrap();

        assert_eq!(
            required.get("app.paopao.video").unwrap(),
            &["group.com.paopao.video"]
        );
        assert_eq!(
            required.get("app.paopao.video.ShareExtension").unwrap(),
            &["group.com.paopao.video"]
        );
    }

    #[test]
    fn rejects_non_object_empty_and_blank_entries() {
        assert!(parse_required_app_groups_json(b"[]").is_err());
        assert!(parse_required_app_groups_json(b"{}").is_err());
        assert!(parse_required_app_groups_json(br#"{"app.paopao.video": "group.x"}"#).is_err());
        assert!(parse_required_app_groups_json(br#"{" app.paopao.video": []}"#).is_err());
        assert!(parse_required_app_groups_json(br#"{"app.paopao.video": [" group.x"]}"#).is_err());
        assert!(parse_required_app_groups_json(br#"{"app.paopao.video": [1]}"#).is_err());
    }

    #[test]
    fn reports_targets_missing_from_the_package() {
        let required = parse_required_app_groups_json(
            br#"{"app.paopao.video": [], "app.paopao.missing": []}"#,
        )
        .unwrap();
        let error = validate_targets(&required, &["app.paopao.video".to_string()]).unwrap_err();

        assert!(error.to_string().contains("app.paopao.missing"));
    }

    #[test]
    fn accepts_profile_with_exact_required_groups() {
        let required =
            parse_required_app_groups_json(br#"{"app.paopao.video": ["group.com.paopao.video"]}"#)
                .unwrap();
        let profiles = [profile(
            "app.paopao.video",
            &["group.com.paopao.video"],
            "2035-01-01T00:00:00Z",
        )];

        validate_profiles(&required, &profiles, at(1_000_000_000), None).unwrap();
    }

    #[test]
    fn reports_bundle_id_and_missing_group_without_suffixing() {
        let required =
            parse_required_app_groups_json(br#"{"app.paopao.video": ["group.com.paopao.video"]}"#)
                .unwrap();
        let profiles = [profile(
            "app.paopao.video",
            &["group.com.paopao.video.TEAMID1234"],
            "2035-01-01T00:00:00Z",
        )];
        let error = validate_profiles(&required, &profiles, at(1_000_000_000), None).unwrap_err();
        let message = error.to_string();

        assert!(message.contains("app.paopao.video"));
        assert!(message.contains("missing required App Group(s): group.com.paopao.video"));
    }

    #[test]
    fn reports_expired_profile() {
        let required = parse_required_app_groups_json(br#"{"app.paopao.video": []}"#).unwrap();
        let profiles = [profile("app.paopao.video", &[], "2030-01-01T00:00:00Z")];
        let error = validate_profiles(
            &required,
            &profiles,
            at(1_900_000_000), // 2030-03-17
            None,
        )
        .unwrap_err();

        assert!(error.to_string().contains("expired at 2030-01-01"));
    }

    #[test]
    fn imported_profile_flow_fails_when_no_exact_profile_matches() {
        let required = parse_required_app_groups_json(
            br#"{
                "app.paopao.video": ["group.com.paopao.video"],
                "app.paopao.video.ShareExtension": ["group.com.paopao.video"]
            }"#,
        )
        .unwrap();
        let profiles = [profile(
            "app.paopao.video",
            &["group.com.paopao.video"],
            "2035-01-01T00:00:00Z",
        )];
        let error = validate_profiles(&required, &profiles, at(1_000_000_000), None).unwrap_err();
        let message = error.to_string();

        assert!(message.contains("app.paopao.video.ShareExtension"));
        assert!(message.contains("no provisioning profile found for this exact Bundle ID"));
        assert!(!message.contains("app.paopao.video: no provisioning profile"));
    }

    #[test]
    fn imported_profiles_can_cover_app_and_extension() {
        let required = parse_required_app_groups_json(
            br#"{
                "app.paopao.video": ["group.com.paopao.video"],
                "app.paopao.video.ShareExtension": ["group.com.paopao.video"]
            }"#,
        )
        .unwrap();
        let profiles = [
            profile(
                "app.paopao.video",
                &["group.com.paopao.video"],
                "2035-01-01T00:00:00Z",
            ),
            profile(
                "app.paopao.video.ShareExtension",
                &["group.com.paopao.video"],
                "2035-01-01T00:00:00Z",
            ),
        ];

        validate_profiles(&required, &profiles, at(1_000_000_000), None).unwrap();
    }

    #[test]
    fn strict_preflight_requires_device_coverage() {
        let required = parse_required_app_groups_json(br#"{"app.paopao.video": []}"#).unwrap();
        let profiles = [profile_with_devices(
            "app.paopao.video",
            &[],
            "2035-01-01T00:00:00Z",
            false,
            Some(&["00008140-AAAA"]),
        )];

        validate_profiles(
            &required,
            &profiles,
            at(1_000_000_000),
            Some("00008140-aaaa"),
        )
        .unwrap();

        let error = validate_profiles(
            &required,
            &profiles,
            at(1_000_000_000),
            Some("00008140-BBBB"),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not include device UDID 00008140-BBBB")
        );
    }

    #[test]
    fn provisions_all_devices_bypasses_device_check() {
        let required = parse_required_app_groups_json(br#"{"app.paopao.video": []}"#).unwrap();
        let profiles = [profile_with_devices(
            "app.paopao.video",
            &[],
            "2035-01-01T00:00:00Z",
            true,
            None,
        )];

        validate_profiles(
            &required,
            &profiles,
            at(1_000_000_000),
            Some("00008140-ANY-DEVICE"),
        )
        .unwrap();
    }

    #[test]
    fn cms_wrapped_profile_still_yields_exact_entitlements() {
        let plist = profile_xml(
            "app.paopao.video",
            &["group.com.paopao.video"],
            "2035-01-01T00:00:00Z",
        );
        // Apple profiles are CMS SignedData; the XML plist is embedded inside the
        // CMS envelope, including older/legacy headers.
        let mut wrapped = b"\x30\x82\x00\x00CMS-LEGACY-HEADER".to_vec();
        wrapped.extend_from_slice(plist.as_bytes());
        wrapped.extend_from_slice(b"CMS-TRAILER");

        let parsed = MobileProvision::load_with_bytes(wrapped).unwrap();
        assert_eq!(parsed.bundle_id().as_deref(), Some("app.paopao.video"));
        assert_eq!(
            app_groups_in_profile(&parsed),
            vec!["group.com.paopao.video".to_string()]
        );
    }
}
