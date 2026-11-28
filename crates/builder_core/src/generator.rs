use crate::manifest::{ContestExportAuthToken, ContestManifest, SignedContestManifest};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use warm_core::{Contest, Result, WarmError};
use warm_crypto::{
    compute_fingerprint, sha256_digest, EvidenceEncryptionKeypair, ManifestSigningKeypair,
};
use warm_policies::{AppPolicy, BrowserPolicy, MonitoringPolicy};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContestBuildConfig {
    pub title: String,
    pub organizer: String,
    pub description: String,
    #[serde(default)]
    pub start_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub end_time: Option<DateTime<Utc>>,
    pub prohibited_apps: Vec<String>,
    pub restricted_domains: Vec<String>,
    pub supported_platforms: Vec<String>,
    pub branding_theme: String,
    pub output_base_dir: PathBuf,
    #[serde(default)]
    pub enable_cpp_compiler: bool,
    #[serde(default)]
    pub participation_mode: warm_core::ParticipationMode,
    #[serde(default)]
    pub account_count: usize,
    #[serde(default)]
    pub pregenerated_records: Option<Vec<warm_core::AccountRecord>>,
}

#[derive(Debug, Clone)]
pub struct ContestDistBundle {
    pub contest_id: String,
    pub root_dir: PathBuf,
    pub signed_manifest: SignedContestManifest,
    pub judge_private_key_path: PathBuf,
    pub manifest_signing_key_priv_path: PathBuf,
    pub checksums_path: PathBuf,
    pub participant_client_path: Option<PathBuf>,
    pub generated_records: Vec<warm_core::AccountRecord>,
    pub credentials_csv: Option<String>,
    pub credentials_html: Option<String>,
    pub credentials_pdf: Option<Vec<u8>>,
    pub included_platforms: Vec<String>,
    pub missing_platforms: Vec<String>,
}

const WEBVIEW2_LOADER_X64: &[u8] = include_bytes!("../../../assets/windows/x64/WebView2Loader.dll");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetBinaryPlatform {
    Windows,
    Linux,
    MacOs,
}

#[derive(Debug, Default)]
struct PlatformBinaries {
    windows: Option<PathBuf>,
    linux: Option<PathBuf>,
    macos: Option<PathBuf>,
}

fn detect_binary_platform(path: &Path) -> Option<TargetBinaryPlatform> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).ok()?;
    if n >= 2 && &magic[..2] == b"MZ" {
        return Some(TargetBinaryPlatform::Windows);
    }
    if n >= 4 && &magic[..4] == b"\x7fELF" {
        return Some(TargetBinaryPlatform::Linux);
    }
    if n >= 4
        && matches!(
            magic,
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
        )
    {
        return Some(TargetBinaryPlatform::MacOs);
    }
    None
}

fn locate_platform_binaries(
    app_base: &str,
    win_env: &str,
    linux_env: &str,
    macos_env: &str,
    legacy_env: &str,
) -> PlatformBinaries {
    let mut found = PlatformBinaries::default();

    for (env_name, slot) in [
        (win_env, TargetBinaryPlatform::Windows),
        (linux_env, TargetBinaryPlatform::Linux),
        (macos_env, TargetBinaryPlatform::MacOs),
    ] {
        if let Ok(p) = std::env::var(env_name) {
            let pb = PathBuf::from(p);
            if pb.exists() && pb.is_file() {
                match slot {
                    TargetBinaryPlatform::Windows => found.windows = Some(pb),
                    TargetBinaryPlatform::Linux => found.linux = Some(pb),
                    TargetBinaryPlatform::MacOs => found.macos = Some(pb),
                }
            }
        }
    }

    let mut candidates = Vec::new();
    if let Ok(p) = std::env::var(legacy_env) {
        candidates.push(PathBuf::from(p));
    }

    let exe_name_win = format!("{app_base}.exe");
    let subdirs = [
        "",
        "bin",
        "windows",
        "bin/windows",
        "linux",
        "bin/linux",
        "macos",
        "bin/macos",
        "bin/macos-arm64",
        "bin/macos-x86_64",
        "..",
        "../bin",
        "../bin/windows",
        "../bin/linux",
        "../bin/macos",
    ];

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for sub in subdirs {
                let base = if sub.is_empty() {
                    dir.to_path_buf()
                } else {
                    dir.join(sub)
                };
                candidates.push(base.join(&exe_name_win));
                candidates.push(base.join(app_base));
            }
        }
    }

    for sub in subdirs {
        let base = if sub.is_empty() {
            PathBuf::from(".")
        } else {
            PathBuf::from(sub)
        };
        candidates.push(base.join(&exe_name_win));
        candidates.push(base.join(app_base));
    }

    let target_roots = ["C:/warm_target", "./target", "../target", "../../target"];
    let profiles = [
        "release",
        "debug",
        "x86_64-pc-windows-msvc/release",
        "x86_64-unknown-linux-gnu/release",
        "aarch64-apple-darwin/release",
        "x86_64-apple-darwin/release",
    ];
    for root in target_roots {
        for prof in profiles {
            let p = PathBuf::from(root).join(prof);
            candidates.push(p.join(&exe_name_win));
            candidates.push(p.join(app_base));
        }
    }

    for c in candidates {
        if !c.exists() || !c.is_file() {
            continue;
        }
        if let Some(plat) = detect_binary_platform(&c) {
            match plat {
                TargetBinaryPlatform::Windows if found.windows.is_none() => found.windows = Some(c),
                TargetBinaryPlatform::Linux if found.linux.is_none() => found.linux = Some(c),
                TargetBinaryPlatform::MacOs if found.macos.is_none() => found.macos = Some(c),
                _ => {}
            }
        }
    }

    found
}

fn is_copyable_toolchain(path: &Path) -> bool {
    let s = path.to_string_lossy();
    !matches!(
        s.as_ref(),
        "/" | "/usr" | "/usr/local" | "/opt" | "/opt/homebrew"
    )
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    if !is_copyable_toolchain(src) {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            continue;
        }
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst.join(entry.file_name()))?;
        } else {
            let _ = fs::copy(entry.path(), dst.join(entry.file_name()));
        }
    }
    Ok(())
}

fn locate_bundled_toolchain_for(platform: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();

    let env_key = match platform {
        "windows" => "WARM_BUNDLED_TOOLCHAIN_WINDOWS",
        "linux" => "WARM_BUNDLED_TOOLCHAIN_LINUX",
        "macos" => "WARM_BUNDLED_TOOLCHAIN_MACOS",
        _ => "WARM_BUNDLED_TOOLCHAIN",
    };
    if let Ok(p) = std::env::var(env_key) {
        candidates.push(PathBuf::from(p));
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("bin").join(platform).join("toolchain"));
            candidates.push(dir.join(platform).join("toolchain"));
            candidates.push(dir.join(format!("toolchain-{platform}")));
            candidates.push(dir.join("../bin").join(platform).join("toolchain"));
        }
    }

    candidates.push(PathBuf::from(format!("./bin/{platform}/toolchain")));
    candidates.push(PathBuf::from(format!("./toolchain-{platform}")));

    let host_matches = (cfg!(target_os = "windows") && platform == "windows")
        || (cfg!(target_os = "linux") && platform == "linux")
        || (cfg!(target_os = "macos") && platform == "macos");

    if host_matches {
        if let Ok(p) = std::env::var("WARM_BUNDLED_TOOLCHAIN") {
            candidates.push(PathBuf::from(p));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("toolchain"));
                candidates.push(dir.join("bin/toolchain"));
                candidates.push(dir.join("../toolchain"));
                candidates.push(dir.join("../../toolchain"));
            }
        }
        candidates.push(PathBuf::from("./toolchain"));
        candidates.push(PathBuf::from("./bin/toolchain"));
        candidates.push(PathBuf::from("../toolchain"));
        candidates.push(PathBuf::from("../../toolchain"));

        #[cfg(target_os = "windows")]
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let local_path = PathBuf::from(&local_app_data);
            candidates.push(local_path.join("WarmAntiCheat/toolchain"));
            let winget_dir = local_path.join("Microsoft/WinGet/Packages");
            if winget_dir.exists() {
                if let Ok(entries) = fs::read_dir(&winget_dir) {
                    for entry in entries.flatten() {
                        let ep = entry.path();
                        if ep.join("mingw64/bin").exists() {
                            candidates.push(ep.join("mingw64"));
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            candidates.push(PathBuf::from("C:\\w64devkit"));
            candidates.push(PathBuf::from("C:\\winlibs"));
            candidates.push(PathBuf::from("C:\\mingw64"));
            candidates.push(PathBuf::from("C:\\msys64\\ucrt64"));
            candidates.push(PathBuf::from("C:\\msys64\\mingw64"));
        }

        #[cfg(not(target_os = "windows"))]
        {
            if let Ok(home) = std::env::var("HOME") {
                candidates.push(PathBuf::from(home).join(".local/share/WarmAntiCheat/toolchain"));
            }
            candidates.push(PathBuf::from("/opt/gcc"));
        }
    }

    candidates.into_iter().find(|c| {
        if platform == "windows" {
            c.join("bin/g++.exe").exists() || c.join("g++.exe").exists()
        } else {
            c.join("bin/g++").exists() || c.join("g++").exists()
        }
    })
}

fn set_unix_executable(_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(_path, perms);
        }
    }
}

pub fn generate_contest_distribution(config: &ContestBuildConfig) -> Result<ContestDistBundle> {
    let contest = Contest::with_times(
        &config.title,
        &config.organizer,
        &config.description,
        config.start_time,
        config.end_time,
    )?;

    let has_explicit = !config.supported_platforms.is_empty();
    let want_win = !has_explicit
        || config
            .supported_platforms
            .iter()
            .any(|p| p.eq_ignore_ascii_case("windows"));
    let want_linux = !has_explicit
        || config
            .supported_platforms
            .iter()
            .any(|p| p.eq_ignore_ascii_case("linux"));
    let want_macos = !has_explicit
        || config
            .supported_platforms
            .iter()
            .any(|p| p.eq_ignore_ascii_case("macos"));

    let contest_dir = config.output_base_dir.join(&contest.id);
    let client_dir = contest_dir.join("client");
    let client_win_dir = client_dir.join("windows");
    let client_linux_dir = client_dir.join("linux");
    let client_macos_dir = client_dir.join("macos");
    let judge_dir = contest_dir.join("judge");
    let judge_keys_dir = judge_dir.join("keys");
    let judge_usb_dir = judge_dir.join("usb_token");
    let manifests_dir = contest_dir.join("manifests");
    let config_dir = contest_dir.join("configuration");
    let checksums_dir = contest_dir.join("checksums");

    let mut dirs_to_create = vec![
        &contest_dir,
        &client_dir,
        &judge_dir,
        &judge_keys_dir,
        &judge_usb_dir,
        &manifests_dir,
        &config_dir,
        &checksums_dir,
    ];
    if want_win {
        dirs_to_create.push(&client_win_dir);
    }
    if want_linux {
        dirs_to_create.push(&client_linux_dir);
    }
    if want_macos {
        dirs_to_create.push(&client_macos_dir);
    }

    for d in dirs_to_create {
        fs::create_dir_all(d).map_err(|e| {
            WarmError::Io(format!("Failed to create directory {}: {e}", d.display()))
        })?;
    }

    let signing_keypair = ManifestSigningKeypair::generate();
    let judge_keypair = EvidenceEncryptionKeypair::generate();

    let app_policy = if config.prohibited_apps.is_empty() {
        AppPolicy::default()
    } else {
        AppPolicy::new(config.prohibited_apps.clone())
    };

    let browser_policy = if config.restricted_domains.is_empty() {
        BrowserPolicy::default()
    } else {
        BrowserPolicy::new(config.restricted_domains.clone())
    };

    let monitoring_policy = MonitoringPolicy {
        app_policy,
        browser_policy,
        heartbeat_interval_secs: 15,
        max_interruption_gap_secs: 60,
        retention_days: contest.retention_days,
        enable_cpp_compiler: config.enable_cpp_compiler,
    };

    if config.enable_cpp_compiler {
        let toolchain_dir = client_dir.join("toolchain");
        let _ = fs::create_dir_all(&toolchain_dir);

        let spec_json = serde_json::json!({
            "name": "GNU GCC / G++ C++23 Toolchain",
            "version": "14.2.0",
            "cxx_standard": "c++23",
            "bits_stdcxx_supported": true,
            "offline_ready": true,
            "platforms": config.supported_platforms
        });
        let spec_str = serde_json::to_string_pretty(&spec_json).unwrap();
        let _ = fs::write(toolchain_dir.join("toolchain_manifest.json"), &spec_str);

        if want_win {
            let tc_win = client_win_dir.join("toolchain");
            let _ = fs::create_dir_all(&tc_win);
            if let Some(src_tc) = locate_bundled_toolchain_for("windows") {
                let _ = copy_dir_all(&src_tc, &tc_win);
                let _ = copy_dir_all(&src_tc, &toolchain_dir);
            }
            let _ = fs::write(tc_win.join("toolchain_manifest.json"), &spec_str);
        }

        if want_linux {
            let tc_linux = client_linux_dir.join("toolchain");
            let _ = fs::create_dir_all(&tc_linux);
            if let Some(src_tc) = locate_bundled_toolchain_for("linux") {
                let _ = copy_dir_all(&src_tc, &tc_linux);
            }
            let _ = fs::write(tc_linux.join("toolchain_manifest.json"), &spec_str);
        }

        if want_macos {
            let tc_macos = client_macos_dir.join("toolchain");
            let _ = fs::create_dir_all(&tc_macos);
            if let Some(src_tc) = locate_bundled_toolchain_for("macos") {
                let _ = copy_dir_all(&src_tc, &tc_macos);
            }
            let _ = fs::write(tc_macos.join("toolchain_manifest.json"), &spec_str);
        }
    }

    let (account_config, judge_csv, judge_html, judge_pdf, generated_records) = if config
        .participation_mode
        == warm_core::ParticipationMode::GeneratedAccounts
        && config.account_count > 0
    {
        let (records, verifiers) = if let Some(ref pre_records) = config.pregenerated_records {
            if !pre_records.is_empty() {
                let mut v_list = Vec::with_capacity(pre_records.len());
                let mut rec_list = Vec::with_capacity(pre_records.len());
                for r in pre_records {
                    let mut rec = r.clone();
                    rec.contest_id = contest.id.clone();
                    let h = warm_crypto::hash_password(&rec.plaintext_password)
                        .map_err(|e| WarmError::Crypto(format!("Failed to hash password: {e}")))?;
                    v_list.push(warm_core::AccountVerifier {
                        account_id: rec.account_id,
                        username: rec.username.clone(),
                        password_hash: h,
                    });
                    rec_list.push(rec);
                }
                (rec_list, v_list)
            } else {
                crate::accounts::generate_participant_accounts(&contest.id, config.account_count)?
            }
        } else {
            crate::accounts::generate_participant_accounts(&contest.id, config.account_count)?
        };
        let csv = crate::accounts::export_credentials_csv(&contest.title, &contest.id, &records);
        let html = crate::accounts::export_credentials_printable_html(
            &contest.title,
            &contest.id,
            &records,
        );
        let pdf = crate::accounts::export_credentials_pdf(&contest.title, &contest.id, &records);
        (
            warm_core::AccountModeConfig {
                mode: warm_core::ParticipationMode::GeneratedAccounts,
                account_count: records.len(),
                verifiers,
            },
            Some(csv),
            Some(html),
            Some(pdf),
            records,
        )
    } else {
        (
            warm_core::AccountModeConfig::default(),
            None,
            None,
            None,
            Vec::new(),
        )
    };

    if let Some(ref csv) = judge_csv {
        let _ = fs::write(judge_dir.join("credentials.csv"), csv);
    }
    if let Some(ref html) = judge_html {
        let _ = fs::write(judge_dir.join("credentials.html"), html);
    }
    if let Some(ref pdf) = judge_pdf {
        let _ = fs::write(judge_dir.join("credentials.pdf"), pdf);
    }

    let usb_token = ContestExportAuthToken {
        contest_id: contest.id.clone(),
        contest_uuid: contest.uuid,
        purpose: "CONTEST_LOG_EXPORT_AUTHORIZATION".to_string(),
        created_at: Utc::now(),
        nonce: uuid::Uuid::new_v4().to_string(),
    };
    let signed_token = usb_token.sign(&signing_keypair)?;
    let token_json = serde_json::to_string_pretty(&signed_token)
        .map_err(|e| WarmError::Serialization(e.to_string()))?;
    fs::write(judge_usb_dir.join("warm_export_auth.token"), token_json)
        .map_err(|e| WarmError::Io(e.to_string()))?;

    let mut binary_checksums = BTreeMap::new();
    let mut copied_participant_client = None;
    let mut included_platforms = Vec::new();
    let mut missing_platforms = Vec::new();

    let participant_bins = locate_platform_binaries(
        "warm_participant_app",
        "WARM_PARTICIPANT_WIN_BIN",
        "WARM_PARTICIPANT_LINUX_BIN",
        "WARM_PARTICIPANT_MACOS_BIN",
        "WARM_PARTICIPANT_BIN",
    );

    if want_win {
        if let Some(ref src_bin) = participant_bins.windows {
            if let Ok(bin_bytes) = fs::read(src_bin) {
                let win_exe_target = client_win_dir.join("Warm-AntiCheat-Participant.exe");
                let _ = fs::write(&win_exe_target, &bin_bytes);
                let win_hash = sha256_digest(&bin_bytes);
                binary_checksums.insert("windows-x86_64".to_string(), win_hash);
                if copied_participant_client.is_none() {
                    copied_participant_client = Some(win_exe_target);
                }
                let bat_content =
                    "@echo off\r\ncd /d \"%~dp0\"\r\nstart \"\" \"%~dp0Warm-AntiCheat-Participant.exe\"\r\n";
                let _ = fs::write(client_win_dir.join("Run-Contest.bat"), bat_content);
                let _ = fs::write(
                    client_win_dir.join("WebView2Loader.dll"),
                    WEBVIEW2_LOADER_X64,
                );
                included_platforms.push("windows".to_string());
            } else {
                binary_checksums.insert("windows-x86_64".to_string(), "PENDING_BUILD".to_string());
                missing_platforms.push("windows".to_string());
            }
        } else {
            binary_checksums.insert("windows-x86_64".to_string(), "PENDING_BUILD".to_string());
            missing_platforms.push("windows".to_string());
        }
    }

    if want_linux {
        if let Some(ref src_bin) = participant_bins.linux {
            if let Ok(bin_bytes) = fs::read(src_bin) {
                let linux_exe_target = client_linux_dir.join("warm_participant_app");
                let _ = fs::write(&linux_exe_target, &bin_bytes);
                set_unix_executable(&linux_exe_target);
                let hash = sha256_digest(&bin_bytes);
                binary_checksums.insert("linux-x86_64".to_string(), hash);
                if copied_participant_client.is_none() {
                    copied_participant_client = Some(linux_exe_target);
                }
                let sh_path = client_linux_dir.join("Run-Contest.sh");
                let sh_content = "#!/bin/sh\nDIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\nchmod +x \"$DIR/warm_participant_app\" 2>/dev/null || true\nexec \"$DIR/warm_participant_app\" \"$@\"\n";
                let _ = fs::write(&sh_path, sh_content);
                set_unix_executable(&sh_path);
                included_platforms.push("linux".to_string());
            } else {
                binary_checksums.insert("linux-x86_64".to_string(), "PENDING_BUILD".to_string());
                missing_platforms.push("linux".to_string());
            }
        } else {
            binary_checksums.insert("linux-x86_64".to_string(), "PENDING_BUILD".to_string());
            missing_platforms.push("linux".to_string());
        }
    }

    if want_macos {
        if let Some(ref src_bin) = participant_bins.macos {
            if let Ok(bin_bytes) = fs::read(src_bin) {
                let macos_exe_target = client_macos_dir.join("warm_participant_app");
                let _ = fs::write(&macos_exe_target, &bin_bytes);
                set_unix_executable(&macos_exe_target);
                let hash = sha256_digest(&bin_bytes);
                binary_checksums.insert("macos-universal".to_string(), hash);
                if copied_participant_client.is_none() {
                    copied_participant_client = Some(macos_exe_target);
                }
                let sh_path = client_macos_dir.join("Run-Contest.sh");
                let sh_content = "#!/bin/sh\nDIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\nchmod +x \"$DIR/warm_participant_app\" 2>/dev/null || true\nexec \"$DIR/warm_participant_app\" \"$@\"\n";
                let _ = fs::write(&sh_path, sh_content);
                set_unix_executable(&sh_path);
                included_platforms.push("macos".to_string());
            } else {
                binary_checksums.insert("macos-universal".to_string(), "PENDING_BUILD".to_string());
                missing_platforms.push("macos".to_string());
            }
        } else {
            binary_checksums.insert("macos-universal".to_string(), "PENDING_BUILD".to_string());
            missing_platforms.push("macos".to_string());
        }
    }

    let judge_bins = locate_platform_binaries(
        "warm_judge_app",
        "WARM_JUDGE_WIN_BIN",
        "WARM_JUDGE_LINUX_BIN",
        "WARM_JUDGE_MACOS_BIN",
        "WARM_JUDGE_BIN",
    );

    if let Some(ref judge_bin) = judge_bins.windows {
        if let Ok(judge_bytes) = fs::read(judge_bin) {
            let win_judge_target = judge_dir.join("Warm-AntiCheat-Judge.exe");
            let _ = fs::write(&win_judge_target, &judge_bytes);
            let bat_content =
                "@echo off\r\ncd /d \"%~dp0\"\r\nstart \"\" \"%~dp0Warm-AntiCheat-Judge.exe\"\r\n";
            let _ = fs::write(judge_dir.join("Launch-Judge.bat"), bat_content);
            let _ = fs::write(judge_dir.join("WebView2Loader.dll"), WEBVIEW2_LOADER_X64);
        }
    }
    if let Some(ref judge_bin) = judge_bins.linux {
        if let Ok(judge_bytes) = fs::read(judge_bin) {
            let unix_judge_target = judge_dir.join("warm_judge_app");
            let _ = fs::write(&unix_judge_target, &judge_bytes);
            set_unix_executable(&unix_judge_target);
            let sh_path = judge_dir.join("Launch-Judge.sh");
            let sh_content = "#!/bin/sh\nDIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\nchmod +x \"$DIR/warm_judge_app\" 2>/dev/null || true\nexec \"$DIR/warm_judge_app\" \"$@\"\n";
            let _ = fs::write(&sh_path, sh_content);
            set_unix_executable(&sh_path);
        }
    }
    if let Some(ref judge_bin) = judge_bins.macos {
        if let Ok(judge_bytes) = fs::read(judge_bin) {
            let mac_judge_target = judge_dir.join("warm_judge_app_macos");
            let _ = fs::write(&mac_judge_target, &judge_bytes);
            set_unix_executable(&mac_judge_target);
        }
    }

    let manifest = ContestManifest {
        contest: contest.clone(),
        policy: monitoring_policy.clone(),
        judge_public_key_hex: judge_keypair.public_key_hex(),
        manifest_signing_key_pub_hex: signing_keypair.public_key_hex(),
        client_binary_checksums: binary_checksums,
        created_at: Utc::now(),
        account_mode: account_config,
    };

    let signed_manifest = manifest.sign(&signing_keypair)?;

    let manifest_bytes = signed_manifest.manifest.canonical_bytes()?;
    let signed_manifest_bytes = serde_json::to_vec_pretty(&signed_manifest)
        .map_err(|e| WarmError::Serialization(e.to_string()))?;

    fs::write(manifests_dir.join("contest_manifest.json"), &manifest_bytes)
        .map_err(|e| WarmError::Io(e.to_string()))?;
    fs::write(
        manifests_dir.join("contest_manifest.json.sig"),
        &signed_manifest.signature_hex,
    )
    .map_err(|e| WarmError::Io(e.to_string()))?;
    let _ = fs::write(
        manifests_dir.join("contest_signed_manifest.json"),
        &signed_manifest_bytes,
    );

    let mut client_target_dirs = Vec::new();
    if want_win {
        client_target_dirs.push(&client_win_dir);
    }
    if want_linux {
        client_target_dirs.push(&client_linux_dir);
    }
    if want_macos {
        client_target_dirs.push(&client_macos_dir);
    }

    for target_dir in &client_target_dirs {
        let _ = fs::write(target_dir.join("contest_manifest.json"), &manifest_bytes);
        let _ = fs::write(
            target_dir.join("contest_manifest.json.sig"),
            &signed_manifest.signature_hex,
        );
        let _ = fs::write(
            target_dir.join("contest_signed_manifest.json"),
            &signed_manifest_bytes,
        );
    }

    let _ = fs::write(judge_dir.join("contest_manifest.json"), &manifest_bytes);
    let _ = fs::write(
        judge_dir.join("contest_manifest.json.sig"),
        &signed_manifest.signature_hex,
    );
    let _ = fs::write(
        judge_dir.join("contest_signed_manifest.json"),
        &signed_manifest_bytes,
    );

    let config_json = serde_json::to_string_pretty(&contest)
        .map_err(|e| WarmError::Serialization(e.to_string()))?;
    fs::write(config_dir.join("contest_config.json"), &config_json)
        .map_err(|e| WarmError::Io(e.to_string()))?;

    let policies_json = serde_json::to_string_pretty(&monitoring_policy)
        .map_err(|e| WarmError::Serialization(e.to_string()))?;
    fs::write(config_dir.join("policies.json"), &policies_json)
        .map_err(|e| WarmError::Io(e.to_string()))?;

    fs::write(
        config_dir.join("judge_evidence_key.pub"),
        judge_keypair.public_key_hex(),
    )
    .map_err(|e| WarmError::Io(e.to_string()))?;
    fs::write(
        config_dir.join("manifest_signing_key.pub"),
        signing_keypair.public_key_hex(),
    )
    .map_err(|e| WarmError::Io(e.to_string()))?;

    for target_dir in &client_target_dirs {
        let target_cfg = target_dir.join("configuration");
        let _ = fs::create_dir_all(&target_cfg);
        let _ = fs::write(target_cfg.join("contest_config.json"), &config_json);
        let _ = fs::write(target_cfg.join("policies.json"), &policies_json);
        let _ = fs::write(
            target_cfg.join("judge_evidence_key.pub"),
            judge_keypair.public_key_hex(),
        );
        let _ = fs::write(
            target_cfg.join("manifest_signing_key.pub"),
            signing_keypair.public_key_hex(),
        );
    }

    let judge_cfg = judge_dir.join("configuration");
    let _ = fs::create_dir_all(&judge_cfg);
    let _ = fs::write(judge_cfg.join("contest_config.json"), &config_json);
    let _ = fs::write(judge_cfg.join("policies.json"), &policies_json);
    let _ = fs::write(
        judge_cfg.join("judge_evidence_key.pub"),
        judge_keypair.public_key_hex(),
    );
    let _ = fs::write(
        judge_cfg.join("manifest_signing_key.pub"),
        signing_keypair.public_key_hex(),
    );

    let judge_priv_path = judge_keys_dir.join("judge_evidence_key.priv");
    fs::write(&judge_priv_path, judge_keypair.private_key_hex())
        .map_err(|e| WarmError::Io(e.to_string()))?;

    let signing_priv_path = judge_keys_dir.join("manifest_signing_key.priv");
    fs::write(&signing_priv_path, signing_keypair.private_key_hex())
        .map_err(|e| WarmError::Io(e.to_string()))?;

    let instructions = format!(
        r#"# Verification Instructions for {title}

**Contest Identifier:** `{id}`
**Contest UUID:** `{uuid}`
**Organizer:** {organizer}

---

## Cryptographic Key Fingerprints

- **Manifest Signing Public Key:** `{signing_pk}`
  - Fingerprint: `{signing_fp}`
- **Judge Decryption Public Key:** `{judge_pk}`
  - Fingerprint: `{judge_fp}`

---

## Authorized USB Export

To perform an authorized USB export, copy the file:
`judge/usb_token/warm_export_auth.token`
to the root of any USB drive. Inserting it into the participant's computer will automatically finalize and export the encrypted evidence log.

---

## Verifying Manifest Authenticity

Run the verification tool with the organizer's public key:

```bash
warm_judge_app verify-manifest \
  --manifest ./manifests/contest_manifest.json \
  --signature ./manifests/contest_manifest.json.sig \
  --public-key ./configuration/manifest_signing_key.pub
```
"#,
        title = contest.title,
        id = contest.id,
        uuid = contest.uuid,
        organizer = contest.organizer,
        signing_pk = signing_keypair.public_key_hex(),
        signing_fp = compute_fingerprint(signing_keypair.verifying_key.as_bytes()),
        judge_pk = judge_keypair.public_key_hex(),
        judge_fp = compute_fingerprint(judge_keypair.public_key.as_bytes()),
    );

    fs::write(
        contest_dir.join("VERIFICATION_INSTRUCTIONS.md"),
        &instructions,
    )
    .map_err(|e| WarmError::Io(e.to_string()))?;
    for target_dir in &client_target_dirs {
        let _ = fs::write(
            target_dir.join("VERIFICATION_INSTRUCTIONS.md"),
            &instructions,
        );
    }

    let checksum_content = format!(
        "{manifest_hash}  manifests/contest_manifest.json\n",
        manifest_hash = sha256_digest(&manifest_bytes),
    );
    let checksums_path = checksums_dir.join("SHA256SUMS.txt");
    fs::write(&checksums_path, checksum_content).map_err(|e| WarmError::Io(e.to_string()))?;

    Ok(ContestDistBundle {
        contest_id: contest.id,
        root_dir: contest_dir,
        signed_manifest,
        judge_private_key_path: judge_priv_path,
        manifest_signing_key_priv_path: signing_priv_path,
        checksums_path,
        participant_client_path: copied_participant_client,
        generated_records,
        credentials_csv: judge_csv,
        credentials_html: judge_html,
        credentials_pdf: judge_pdf,
        included_platforms,
        missing_platforms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_contest_distribution() {
        let temp_dir =
            std::env::temp_dir().join(format!("warm_dist_test_{}", uuid::Uuid::new_v4()));

        let config = ContestBuildConfig {
            title: "GOCUP 1".to_string(),
            organizer: "National Committee".to_string(),
            description: "Test Contest".to_string(),
            start_time: None,
            end_time: None,
            prohibited_apps: vec!["ollama.exe".to_string(), "lmstudio.exe".to_string()],
            restricted_domains: vec!["chatgpt.com".to_string(), "claude.ai".to_string()],
            supported_platforms: vec!["windows".to_string(), "linux".to_string()],
            branding_theme: "dark".to_string(),
            output_base_dir: temp_dir.clone(),
            enable_cpp_compiler: false,
            participation_mode: warm_core::ParticipationMode::NoAccounts,
            account_count: 0,
            pregenerated_records: None,
        };

        let bundle = generate_contest_distribution(&config).expect("Generation should succeed");
        assert_eq!(bundle.contest_id, "gocup-1");
        assert!(bundle.root_dir.exists());

        assert!(bundle
            .root_dir
            .join("manifests/contest_manifest.json")
            .exists());
        assert!(bundle
            .root_dir
            .join("manifests/contest_manifest.json.sig")
            .exists());
        assert!(bundle
            .root_dir
            .join("configuration/contest_config.json")
            .exists());
        assert!(bundle.root_dir.join("configuration/policies.json").exists());
        assert!(bundle
            .root_dir
            .join("configuration/judge_evidence_key.pub")
            .exists());
        assert!(bundle
            .root_dir
            .join("configuration/manifest_signing_key.pub")
            .exists());
        assert!(bundle.judge_private_key_path.exists());
        assert!(bundle.checksums_path.exists());
        assert!(bundle
            .root_dir
            .join("judge/usb_token/warm_export_auth.token")
            .exists());
        assert!(bundle
            .root_dir
            .join("VERIFICATION_INSTRUCTIONS.md")
            .exists());

        assert!(!bundle
            .root_dir
            .join("client/judge_evidence_key.priv")
            .exists());

        assert!(bundle.signed_manifest.verify().is_ok());

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_generate_contest_distribution_with_accounts() {
        let temp_dir =
            std::env::temp_dir().join(format!("warm_dist_acc_test_{}", uuid::Uuid::new_v4()));

        let config = ContestBuildConfig {
            title: "GOCUP Mode B".to_string(),
            organizer: "National Committee".to_string(),
            description: "Accounts Test Contest".to_string(),
            start_time: None,
            end_time: None,
            prohibited_apps: vec![],
            restricted_domains: vec![],
            supported_platforms: vec!["windows".to_string()],
            branding_theme: "dark".to_string(),
            output_base_dir: temp_dir.clone(),
            enable_cpp_compiler: false,
            participation_mode: warm_core::ParticipationMode::GeneratedAccounts,
            account_count: 5,
            pregenerated_records: None,
        };

        let bundle = generate_contest_distribution(&config).expect("Generation should succeed");
        assert!(bundle.signed_manifest.verify().is_ok());
        assert_eq!(
            bundle.signed_manifest.manifest.account_mode.mode,
            warm_core::ParticipationMode::GeneratedAccounts
        );
        assert_eq!(
            bundle.signed_manifest.manifest.account_mode.verifiers.len(),
            5
        );

        let judge_csv = bundle.root_dir.join("judge/credentials.csv");
        assert!(judge_csv.exists());
        let csv_content = fs::read_to_string(judge_csv).unwrap();
        assert!(csv_content.contains("GOCUP-MODE-B-001"));
        assert!(csv_content.contains("GOCUP-MODE-B-005"));

        let judge_pdf = bundle.root_dir.join("judge/credentials.pdf");
        assert!(judge_pdf.exists());
        let pdf_bytes = fs::read(judge_pdf).unwrap();
        assert!(pdf_bytes.starts_with(b"%PDF-1.4"));

        assert!(!bundle.root_dir.join("client/credentials.csv").exists());
        assert!(!bundle
            .root_dir
            .join("client/windows/credentials.csv")
            .exists());

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_generate_contest_distribution_linux_only_with_elf() {
        let temp_dir =
            std::env::temp_dir().join(format!("warm_dist_linux_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();
        let mock_elf = temp_dir.join("mock_warm_participant_app");
        fs::write(&mock_elf, b"\x7fELF\x02\x01\x01\x00mock_linux_binary").unwrap();
        std::env::set_var("WARM_PARTICIPANT_LINUX_BIN", &mock_elf);

        let config = ContestBuildConfig {
            title: "GOCUP Linux".to_string(),
            organizer: "National Committee".to_string(),
            description: "Linux Test Contest".to_string(),
            start_time: None,
            end_time: None,
            prohibited_apps: vec![],
            restricted_domains: vec![],
            supported_platforms: vec!["linux".to_string()],
            branding_theme: "dark".to_string(),
            output_base_dir: temp_dir.clone(),
            enable_cpp_compiler: false,
            participation_mode: warm_core::ParticipationMode::NoAccounts,
            account_count: 0,
            pregenerated_records: None,
        };

        let bundle = generate_contest_distribution(&config).expect("Generation should succeed");
        std::env::remove_var("WARM_PARTICIPANT_LINUX_BIN");

        assert!(bundle.included_platforms.contains(&"linux".to_string()));
        assert!(!bundle.root_dir.join("client/windows").exists());
        assert!(!bundle.root_dir.join("client/macos").exists());
        assert!(bundle
            .root_dir
            .join("client/linux/warm_participant_app")
            .exists());
        assert!(bundle.root_dir.join("client/linux/Run-Contest.sh").exists());
        assert!(bundle
            .root_dir
            .join("client/linux/configuration/policies.json")
            .exists());
        assert!(bundle
            .root_dir
            .join("client/linux/contest_manifest.json")
            .exists());

        let _ = fs::remove_dir_all(temp_dir);
    }
}
