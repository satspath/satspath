//! Optional public-profile transport. A downloaded candidate is never a routing authority.
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use satspath_core::{privacy::canonical_identifier, registry::Registry, SignedPaymentProfile};
use serde::Serialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    sync::Mutex,
};

use crate::{
    config::AppState,
    handlers::{profile::profile_response, wallet::load_wallet},
    types::now,
};

const MAX_BYTES: usize = 50 * 1024;
const MAX_CANDIDATES: usize = 16;

async fn receive_candidates<R, W, F, Fut>(
    output: &mut R,
    input: &mut W,
    mut validate: F,
) -> Result<SignedPaymentProfile>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<SignedPaymentProfile>>,
{
    // Count and per-frame bounds also cap total IPC bytes at 16 * (50 KiB + 4).
    for _ in 0..MAX_CANDIDATES {
        let size = output.read_u32().await? as usize;
        if size == 0 || size > MAX_BYTES {
            bail!("candidate size limit");
        }
        let mut bytes = vec![0; size];
        output.read_exact(&mut bytes).await?;
        match validate(bytes).await {
            Ok(signed) => {
                input.write_all(&[1]).await?;
                return Ok(signed);
            }
            Err(_) => input.write_all(&[0]).await?,
        }
    }
    bail!("candidate limit exhausted")
}

#[derive(Clone, Serialize)]
pub(crate) struct TransportStatus {
    pub state: &'static str,
    pub announcements: usize,
    pub last_publish: Option<i64>,
    pub last_resolution: Option<i64>,
    pub active_peers: Option<usize>,
}

pub(crate) struct Bridge {
    pub status: Mutex<TransportStatus>,
    resolution: Mutex<()>,
}

impl Bridge {
    pub fn new(enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            status: Mutex::new(TransportStatus {
                state: if enabled { "starting" } else { "disabled" },
                announcements: 0,
                last_publish: None,
                last_resolution: None,
                active_peers: None,
            }),
            resolution: Mutex::new(()),
        })
    }
}

const P2P_BRIDGE_RELATIVE_PATH: &str = "sdk/satspath-p2p/src/bridge.mjs";

/// Resolves a fixed SDK script path inside an explicitly configured trusted local checkout.
/// Rejects unset, empty, relative, missing, non-file, or symlink-escaping paths.
pub(crate) fn resolve_sdk_script(sdk_root: Option<&Path>, relative: &str) -> Result<PathBuf> {
    let root = sdk_root
        .filter(|path| !path.as_os_str().is_empty())
        .context(
        "SATSPATH_SDK_ROOT is not configured; set it to a trusted local satspath-sdk checkout path",
    )?;
    if !root.is_absolute() {
        bail!(
            "SATSPATH_SDK_ROOT must be an absolute path to a trusted local satspath-sdk checkout"
        );
    }
    let rel = Path::new(relative);
    if rel.is_absolute()
        || rel
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("SDK script path must be a normalized relative path");
    }
    let canonical_root = root
        .canonicalize()
        .context("invalid SATSPATH_SDK_ROOT directory")?;
    if !canonical_root.is_dir() {
        bail!("SATSPATH_SDK_ROOT must be a directory");
    }
    let script = canonical_root
        .join(rel)
        .canonicalize()
        .with_context(|| format!("missing {relative} under SATSPATH_SDK_ROOT"))?;
    if !script.starts_with(&canonical_root) {
        bail!("SDK script path escapes SATSPATH_SDK_ROOT");
    }
    if !script.is_file() {
        bail!("SDK script path is not a regular file");
    }
    Ok(script)
}

fn command_with_root(sdk_root: Option<&Path>, mode: &str, alias: &str) -> Result<Command> {
    // Fixed trusted script under an explicit SATSPATH_SDK_ROOT. No peer-supplied path, shell, or download.
    let script = resolve_sdk_script(sdk_root, P2P_BRIDGE_RELATIVE_PATH)?;
    let mut cmd = Command::new("node");
    cmd.arg(script)
        .arg(mode)
        .arg(alias)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env_clear();
    // Node/native runtime needs these on Windows; do not inherit daemon secrets.
    for key in ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    Ok(cmd)
}

fn command(mode: &str, alias: &str) -> Result<Command> {
    let sdk_root = std::env::var_os("SATSPATH_SDK_ROOT").map(PathBuf::from);
    command_with_root(sdk_root.as_deref(), mode, alias)
}

pub(crate) fn validate_candidate(
    bytes: &[u8],
    alias: &str,
    prior: Option<&SignedPaymentProfile>,
) -> Result<SignedPaymentProfile> {
    if bytes.len() > MAX_BYTES {
        bail!("candidate size limit");
    }
    let text = std::str::from_utf8(bytes)?;
    satspath_core::validation::assert_no_private_material(text)?;
    let signed: SignedPaymentProfile = serde_json::from_str(text)?;
    if signed
        .profile
        .expires_at
        .is_some_and(|expiry| expiry.checked_add(60).is_none())
    {
        bail!("invalid expiry");
    }
    Registry::validate_profile_write(alias, &signed)?;
    if signed.profile.revoked {
        bail!("revoked candidate");
    }
    if let Some(old) = prior {
        if old.profile.revoked {
            bail!("existing identity is revoked");
        }
        // Bare profiles cannot prove full rotation history/checkpoint continuity.
        if old.profile.identity_pubkey != signed.profile.identity_pubkey {
            bail!("pinned identity differs; use existing transparent rotation flow");
        }
        if old.profile.updated_at > signed.profile.updated_at {
            bail!("stale candidate");
        }
        match (old.profile.sequence, signed.profile.sequence) {
            (Some(_), None) => bail!("sequence downgrade"),
            (Some(old_seq), Some(new_seq)) if new_seq < old_seq => bail!("stale sequence"),
            (Some(old_seq), Some(new_seq))
                if new_seq == old_seq
                    && serde_json::to_vec(old)? != serde_json::to_vec(&signed)? =>
            {
                bail!("conflicting sequence")
            }
            _ => {}
        }
    }
    Ok(signed)
}

fn validate_local_candidate(
    home: &Path,
    bytes: &[u8],
    alias: &str,
) -> Result<SignedPaymentProfile> {
    let prior = satspath_core::TransactionalTransparencyStore::profile_read_only(home, alias)?;
    let signed = validate_candidate(bytes, alias, prior.as_ref())?;
    // Both transactional and legacy identity pins constrain every candidate.
    let registry = Registry::open(home)?;
    if registry.is_registered(alias) {
        validate_candidate(bytes, alias, Some(registry.resolve_alias(alias)?))?;
    }
    Ok(signed)
}

fn publication(state: &AppState) -> Result<Option<(String, Vec<u8>)>> {
    let response = profile_response(state)?;
    let Some(signed) = response.signed_profile else {
        return Ok(None);
    };
    if response.wallet.identity_pubkey.as_deref() != Some(&signed.profile.identity_pubkey) {
        bail!("not local identity");
    }
    // Withdraw strictly at expiry, without the core's receive clock-skew grace.
    if signed.profile.revoked
        || signed
            .profile
            .expires_at
            .is_some_and(|expiry| expiry <= now())
    {
        return Ok(None);
    }
    let alias = signed.profile.alias.clone();
    let bytes = serde_json::to_vec(&signed)?;
    validate_candidate(&bytes, &alias, None)?;
    Ok(Some((alias, bytes)))
}

async fn stop_child(child: &mut Child) {
    child.stdin.take(); // EOF requests graceful swarm shutdown.
    if tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

pub(crate) async fn supervise(state: AppState, mut shutdown: tokio::sync::oneshot::Receiver<()>) {
    let mut child: Option<Child> = None;
    let mut previous = None;
    let mut ticks = tokio::time::interval(Duration::from_secs(2));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! { _ = &mut shutdown => break, _ = ticks.tick() => {} }
        if let Some(process) = child.as_mut() {
            if !matches!(process.try_wait(), Ok(None)) {
                child = None;
                previous = None;
                let mut status = state.p2p.status.lock().await;
                status.state = "degraded";
                status.announcements = 0;
            }
        }
        let snapshot = {
            let _guard = tokio::select! {
                _ = &mut shutdown => break,
                guard = state.mutation_lock.lock() => guard,
            };
            publication(&state)
        };
        let (snapshot, idle_state) = match snapshot {
            Ok(value) => (value, "active"),
            Err(_) => (None, "degraded"),
        };
        if snapshot == previous {
            if snapshot.is_none() {
                let mut status = state.p2p.status.lock().await;
                status.state = idle_state;
                status.announcements = 0;
            }
            continue;
        }
        if let Some(mut process) = child.take() {
            stop_child(&mut process).await;
        }
        {
            let mut status = state.p2p.status.lock().await;
            status.announcements = 0;
            status.state = "starting";
        }
        previous = snapshot.clone();
        if let Some((alias, bytes)) = snapshot {
            let started = async {
                let mut process = command("publish", &alias)?.spawn()?;
                process
                    .stdin
                    .as_mut()
                    .context("stdin")?
                    .write_all(&bytes)
                    .await?;
                process
                    .stdin
                    .as_mut()
                    .context("stdin")?
                    .write_all(b"\n")
                    .await?;
                let mut reply = Vec::new();
                process
                    .stdout
                    .take()
                    .context("stdout")?
                    .take(7)
                    .read_to_end(&mut reply)
                    .await?;
                if reply != b"active\n" {
                    bail!("bridge failed");
                }
                Ok::<_, anyhow::Error>(process)
            };
            // kill_on_drop protects cancellation during startup.
            let result = tokio::select! {
                _ = &mut shutdown => break,
                result = tokio::time::timeout(Duration::from_secs(20), started) => result,
            };
            let mut status = state.p2p.status.lock().await;
            match result {
                Ok(Ok(process)) => {
                    child = Some(process);
                    status.state = "active";
                    status.announcements = 1;
                    status.last_publish = Some(now());
                }
                _ => {
                    status.state = "degraded";
                    previous = None;
                }
            }
        } else {
            state.p2p.status.lock().await.state = idle_state;
        }
    }
    if let Some(mut process) = child {
        stop_child(&mut process).await;
    }
    let mut status = state.p2p.status.lock().await;
    status.state = "stopped";
    status.announcements = 0;
}

pub(crate) async fn resolve_candidate(state: &AppState, alias: &str) -> Result<serde_json::Value> {
    if state.p2p.status.lock().await.state == "disabled" {
        bail!("P2P disabled");
    }
    let _permit = state
        .p2p
        .resolution
        .try_lock()
        .context("P2P resolution busy")?;
    satspath_core::privacy::validate_ascii_identifier(alias)?;
    if alias.len() > 254 || canonical_identifier(alias).is_empty() {
        bail!("invalid alias");
    }
    let received = async {
        let mut child = command("resolve", alias)?.spawn()?;
        let mut output = child.stdout.take().context("stdout")?;
        let mut input = child.stdin.take().context("stdin")?;
        let signed = receive_candidates(&mut output, &mut input, |bytes| async move {
            let _guard = state.mutation_lock.lock().await;
            validate_local_candidate(&state.home, &bytes, alias)
        })
        .await?;
        // Keep the parent-liveness pipe open until the accepted child exits.
        if !child.wait().await?.success() {
            bail!("P2P unavailable");
        }
        Ok::<_, anyhow::Error>(signed)
    };
    let signed = tokio::time::timeout(Duration::from_secs(30), received).await??;
    let methods = satspath_core::verify_payment_method_states(&signed.profile, now());
    state.p2p.status.lock().await.last_resolution = Some(now());
    Ok(
        serde_json::json!({ "source": "hyperswarm", "routing_eligible": false,
        "profile_signature_verified": true, "identifier_verified": false,
        "key_continuity_verified": false, "transparency_verified": false,
        "identifier_scope": identifier_scope(alias), "payment_method_states": methods,
        "signed_profile": signed,
        "warning": "Candidate only. Namespace authority and remote transparency are unverified. Not imported or usable for routing." }),
    )
}

pub(crate) fn identifier_scope(alias: &str) -> &'static str {
    let domain = canonical_identifier(alias)
        .split_once('@')
        .map(|(_, d)| d.to_owned())
        .unwrap_or_default();
    if domain.ends_with(".local") || domain.ends_with(".test") || domain == "localhost" {
        "local_dev"
    } else {
        "self_asserted"
    }
}

pub(crate) fn local_summary(state: &AppState) -> Result<serde_json::Value> {
    let wallet = load_wallet(&state.home)?;
    let trust = wallet
        .alias
        .as_deref()
        .and_then(|alias| crate::handlers::resolve::resolve_profile_read_only(state, alias).ok());
    let fingerprint = wallet
        .identity_pubkey
        .as_deref()
        .map(satspath_core::crypto::fingerprint_pubkey)
        .transpose()?;
    Ok(serde_json::json!({ "fingerprint": fingerprint,
        "active_aliases": usize::from(wallet.alias.is_some()),
        "identifier_scope": wallet.alias.as_deref().map(identifier_scope),
        "identifier_authority": if trust.as_ref().is_some_and(|resolved| resolved.verification.identifier_verified) { "attested" } else { "unverified" },
        "verification": trust.as_ref().map(|resolved| serde_json::json!({
            "profile_signature_verified": resolved.verification.profile_signature_verified,
            "identifier_verified": resolved.verification.identifier_verified,
            "key_continuity_verified": resolved.verification.key_continuity_verified,
            "transparency_inclusion_verified": resolved.verification.transparency_inclusion_verified,
            "payment_methods_verified": resolved.verification.payment_methods_verified
        })),
        "capabilities": trust.as_ref().map(|resolved| resolved.signed_profile.profile.methods.iter().map(|method| method.method_name()).collect::<Vec<_>>()),
        "privacy": { "plaintext_dht_aliases": false, "private_keys_transmitted": false, "spending_keys_transmitted": false, "peer_addresses_logged": false },
        "routing_policy": "Existing transparency-verified routing only; P2P candidates do not grant authority" }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use satspath_core::crypto::{generate_identity_keypair, sign_profile};

    fn fixture(alias: &str) -> SignedPaymentProfile {
        let key = generate_identity_keypair();
        let profile = serde_json::from_value(serde_json::json!({
            "alias": alias, "identity_pubkey": hex::encode(key.public_key.serialize()),
            "methods": [], "updated_at": now(), "sequence": 2, "revoked": false
        }))
        .unwrap();
        sign_profile(profile, &key.secret_key).unwrap()
    }
    fn bytes(profile: &SignedPaymentProfile) -> Vec<u8> {
        serde_json::to_vec(profile).unwrap()
    }

    fn persistent_files(home: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        let mut files = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(home).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(persistent_files(&path));
            } else {
                let name = path.file_name().unwrap().to_string_lossy();
                if !name.ends_with(".sqlite3-shm") && !name.ends_with(".sqlite3-wal") {
                    files.insert(path.clone(), std::fs::read(&path).unwrap());
                }
            }
        }
        files
    }

    #[test]
    fn candidate_validation_never_initializes_missing_state_or_ignores_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("missing");
        let signed = fixture("alice@example.test");
        assert!(validate_local_candidate(&home, b"{", &signed.profile.alias).is_err());
        assert!(validate_local_candidate(&home, &bytes(&signed), &signed.profile.alias).is_ok());
        assert!(!home.exists());

        assert!(
            validate_local_candidate(dir.path(), &bytes(&signed), &signed.profile.alias).is_ok()
        );
        assert!(validate_local_candidate(dir.path(), b"{", &signed.profile.alias).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        let path = dir.path().join("satspath-transparency-v1.sqlite3");
        std::fs::write(&path, b"corrupt database").unwrap();
        let before = persistent_files(dir.path());
        assert!(
            validate_local_candidate(dir.path(), &bytes(&signed), &signed.profile.alias).is_err()
        );
        assert_eq!(persistent_files(dir.path()), before);
    }

    #[test]
    fn read_only_candidate_validation_enforces_both_stores_without_writes() {
        use crate::handlers::{
            profile::sign_and_store,
            wallet::{load_or_create_identity, save_wallet},
        };
        let dir = tempfile::tempdir().unwrap();
        let mut wallet = load_or_create_identity(dir.path()).unwrap();
        let alias = "alice@example.test";
        wallet.alias = Some(alias.into());
        wallet.lightning_address = Some(alias.into());
        sign_and_store(dir.path(), &mut wallet, "devnet").unwrap();
        save_wallet(dir.path(), &wallet).unwrap();
        let signed =
            satspath_core::TransactionalTransparencyStore::profile_read_only(dir.path(), alias)
                .unwrap()
                .unwrap();
        let before = persistent_files(dir.path());
        assert!(validate_local_candidate(dir.path(), &bytes(&signed), alias).is_ok());
        let replacement = fixture(alias);
        assert!(validate_local_candidate(dir.path(), &bytes(&replacement), alias).is_err());
        assert_eq!(persistent_files(dir.path()), before);

        Registry::open(dir.path())
            .unwrap()
            .register_profile(replacement)
            .unwrap();
        let before = persistent_files(dir.path());
        assert!(validate_local_candidate(dir.path(), &bytes(&signed), alias).is_err());
        assert_eq!(persistent_files(dir.path()), before);
    }

    #[test]
    fn signature_is_not_namespace_authority() {
        let signed = fixture("truja@binance.com");
        assert!(validate_candidate(&bytes(&signed), "truja@binance.com", None).is_ok());
        assert_eq!(identifier_scope("truja@binance.com"), "self_asserted");
        assert_eq!(identifier_scope("rodrigo@test.local"), "local_dev");
        assert_eq!(identifier_scope("rodrigo@example.test"), "local_dev");
    }
    #[test]
    fn rejects_untrusted_input_and_alias_substitution() {
        let signed = fixture("alice@example.com");
        assert!(validate_candidate(&bytes(&signed), "bob@example.com", None).is_err());
        assert!(validate_candidate(b"{", "alice@example.com", None).is_err());
        assert!(validate_candidate(&[255], "alice@example.com", None).is_err());
        assert!(validate_candidate(&vec![0; MAX_BYTES + 1], "alice@example.com", None).is_err());
        let mut forged = signed.clone();
        forged.profile.updated_at += 1;
        assert!(validate_candidate(&bytes(&forged), "alice@example.com", None).is_err());
        let mut private = serde_json::to_value(&signed).unwrap();
        private["identity_secret_key"] = serde_json::json!("xprv123456");
        assert!(validate_candidate(
            &serde_json::to_vec(&private).unwrap(),
            "alice@example.com",
            None
        )
        .is_err());
    }
    #[test]
    fn rejects_revoked_expired_and_overflowing_expiry() {
        let key = generate_identity_keypair();
        let mut profile = fixture("alice@example.com").profile;
        profile.identity_pubkey = hex::encode(key.public_key.serialize());
        profile.revoked = true;
        let revoked = sign_profile(profile.clone(), &key.secret_key).unwrap();
        assert!(validate_candidate(&bytes(&revoked), &profile.alias, None).is_err());
        profile.revoked = false;
        profile.expires_at = Some(now() - 120);
        let expired = sign_profile(profile.clone(), &key.secret_key).unwrap();
        assert!(validate_candidate(&bytes(&expired), &profile.alias, None).is_err());
        profile.expires_at = Some(i64::MAX);
        let overflow = sign_profile(profile.clone(), &key.secret_key).unwrap();
        assert!(validate_candidate(&bytes(&overflow), &profile.alias, None).is_err());
    }
    #[test]
    fn pins_cannot_be_replaced_or_replayed() {
        let old = fixture("alice@example.com");
        assert!(validate_candidate(&bytes(&old), &old.profile.alias, Some(&old)).is_ok());
        let replacement = fixture("alice@example.com");
        assert!(validate_candidate(&bytes(&replacement), &old.profile.alias, Some(&old)).is_err());
        let mut prior = old.clone();
        prior.profile.sequence = Some(3);
        assert!(validate_candidate(&bytes(&old), &old.profile.alias, Some(&prior)).is_err());
        prior.profile.sequence = Some(2);
        prior.profile.updated_at -= 1;
        assert!(validate_candidate(&bytes(&old), &old.profile.alias, Some(&prior)).is_err());
        prior = old.clone();
        prior.profile.revoked = true;
        assert!(validate_candidate(&bytes(&old), &old.profile.alias, Some(&prior)).is_err());
    }
    #[test]
    fn process_arguments_are_fixed_and_environment_is_filtered() {
        let sdk_root = tempfile::tempdir().unwrap();
        let bridge = sdk_root.path().join(P2P_BRIDGE_RELATIVE_PATH);
        std::fs::create_dir_all(bridge.parent().unwrap()).unwrap();
        std::fs::write(&bridge, b"// test stub\n").unwrap();
        let expected_script = bridge.canonicalize().unwrap();

        let command = command_with_root(
            Some(sdk_root.path()),
            "resolve",
            "alice@example.com; echo secret",
        )
        .unwrap();
        let std = command.as_std();
        assert_eq!(std.get_program(), "node");
        let args: Vec<_> = std.get_args().collect();
        assert_eq!(args.len(), 3);
        assert_eq!(args[0], expected_script.as_os_str());
        assert_eq!(args[1], "resolve");
        assert_eq!(args[2], "alice@example.com; echo secret");
        assert!(!std.get_envs().any(|(key, _)| key == "SATSPATHD_AUTH_TOKEN"));
        assert!(!std.get_envs().any(|(key, _)| key == "SATSPATH_SDK_ROOT"));
    }

    #[test]
    fn sdk_root_validation_fails_closed() {
        assert!(resolve_sdk_script(None, P2P_BRIDGE_RELATIVE_PATH).is_err());
        assert!(resolve_sdk_script(Some(Path::new("")), P2P_BRIDGE_RELATIVE_PATH).is_err());
        assert!(
            resolve_sdk_script(Some(Path::new("relative/sdk")), P2P_BRIDGE_RELATIVE_PATH).is_err()
        );

        let empty_root = tempfile::tempdir().unwrap();
        assert!(resolve_sdk_script(Some(empty_root.path()), P2P_BRIDGE_RELATIVE_PATH).is_err());
        assert!(resolve_sdk_script(Some(empty_root.path()), "../escape.mjs").is_err());

        let file_root = empty_root.path().join("not-a-dir");
        std::fs::write(&file_root, b"x").unwrap();
        assert!(resolve_sdk_script(Some(&file_root), P2P_BRIDGE_RELATIVE_PATH).is_err());

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let outside_script = outside.path().join("bridge.mjs");
            std::fs::write(&outside_script, b"// outside\n").unwrap();
            let escaped = empty_root.path().join(P2P_BRIDGE_RELATIVE_PATH);
            std::fs::create_dir_all(escaped.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&outside_script, &escaped).unwrap();
            assert!(resolve_sdk_script(Some(empty_root.path()), P2P_BRIDGE_RELATIVE_PATH).is_err());
        }
    }

    #[tokio::test]
    async fn ipc_rejects_raced_signature_and_key_candidates_then_accepts_valid_profile() {
        let prior = fixture("alice@example.com");
        let mut forged = prior.clone();
        forged.profile.updated_at += 1;
        let replacement = fixture(&prior.profile.alias);
        let candidates = vec![bytes(&forged), bytes(&replacement), bytes(&prior)];
        let (mut parent, mut child) = tokio::io::duplex(MAX_BYTES * 2);
        let peer = tokio::spawn(async move {
            for (candidate, expected) in candidates.into_iter().zip([0, 0, 1]) {
                child.write_u32(candidate.len() as u32).await.unwrap();
                // Exercise fragmented IPC frames, not just one read per profile.
                for chunk in candidate.chunks(17) {
                    child.write_all(chunk).await.unwrap();
                }
                assert_eq!(child.read_u8().await.unwrap(), expected);
            }
        });
        let (mut reader, mut writer) = tokio::io::split(&mut parent);
        let accepted = receive_candidates(&mut reader, &mut writer, |candidate| {
            std::future::ready(validate_candidate(
                &candidate,
                &prior.profile.alias,
                Some(&prior),
            ))
        })
        .await
        .unwrap();
        assert_eq!(bytes(&accepted), bytes(&prior));
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn ipc_bounds_candidate_count_and_rejects_oversized_or_truncated_frames() {
        let (mut parent, mut child) = tokio::io::duplex(64);
        let peer = tokio::spawn(async move {
            for _ in 0..MAX_CANDIDATES {
                child.write_u32(1).await.unwrap();
                child.write_all(b"{").await.unwrap();
                assert_eq!(child.read_u8().await.unwrap(), 0);
            }
        });
        let (mut reader, mut writer) = tokio::io::split(&mut parent);
        let error = receive_candidates(&mut reader, &mut writer, |candidate| {
            std::future::ready(validate_candidate(&candidate, "alice@example.com", None))
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("candidate limit"));
        peer.await.unwrap();

        for (length, payload) in [
            (u32::MAX, b"".as_slice()),
            (4, b"{".as_slice()),
            (0, b"".as_slice()),
        ] {
            let (mut parent, mut child) = tokio::io::duplex(64);
            child.write_u32(length).await.unwrap();
            child.write_all(payload).await.unwrap();
            child.shutdown().await.unwrap();
            let (mut reader, mut writer) = tokio::io::split(&mut parent);
            assert!(receive_candidates(
                &mut reader,
                &mut writer,
                |_| -> std::future::Ready<Result<SignedPaymentProfile>> {
                    panic!("bad frame must not reach validation")
                }
            )
            .await
            .is_err());
        }
    }
}
