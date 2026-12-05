use clap::{Parser, Subcommand};

pub mod account;
pub mod device;
pub mod macho;
pub mod sign;

#[derive(Debug, Parser)]
#[command(
    name = "plumesign",
    author,
    version,
    about = "iOS code signing and inspection tool",
    disable_help_subcommand = true,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Sign an iOS app bundle with certificate and provisioning profile
    Sign(sign::SignArgs),
    /// Inspect Mach-O binaries
    MachO(macho::MachArgs),
    /// Manage Apple Developer account authentication
    Account(account::AccountArgs),
    /// Device management commands
    Device(device::DeviceArgs),
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn required_app_groups_flag_parses_with_boolean_apple_id() {
        let cli = Cli::try_parse_from([
            "plumesign",
            "sign",
            "--package",
            "App.ipa",
            "--apple-id",
            "--required-app-groups",
            "groups.json",
        ])
        .unwrap();

        let Commands::Sign(args) = cli.command else {
            panic!("expected sign command");
        };
        assert!(args.apple_id);
        assert_eq!(args.required_app_groups, Some(PathBuf::from("groups.json")));
    }

    #[test]
    fn provision_accepts_single_and_repeated_paths() {
        let single = Cli::try_parse_from([
            "plumesign",
            "sign",
            "--package",
            "App.ipa",
            "--apple-id",
            "--provision",
            "app.mobileprovision",
        ])
        .unwrap();
        let Commands::Sign(args) = single.command else {
            panic!("expected sign command");
        };
        assert_eq!(
            args.provisioning_files,
            Some(vec![PathBuf::from("app.mobileprovision")])
        );

        let repeated = Cli::try_parse_from([
            "plumesign",
            "sign",
            "--package",
            "App.ipa",
            "--apple-id",
            "--provision",
            "app.mobileprovision",
            "--provision",
            "extension.mobileprovision",
        ])
        .unwrap();
        let Commands::Sign(args) = repeated.command else {
            panic!("expected sign command");
        };
        assert_eq!(
            args.provisioning_files,
            Some(vec![
                PathBuf::from("app.mobileprovision"),
                PathBuf::from("extension.mobileprovision"),
            ])
        );
    }
}
