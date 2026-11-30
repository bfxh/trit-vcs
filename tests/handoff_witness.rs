//! 交接包必须把提交的 witness 一起搬走，并在离线复核时验树/父树/通过状态。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use trit_vcs::accept::AcceptReceipt;
use trit_vcs::attestation::Attestation;
use trit_vcs::handoff::{self, Manifest};
use trit_vcs::hash::Hash;
use trit_vcs::keys::{TrustEntry, TrustStore};
use trit_vcs::repo::{CommitRequest, Repo};
use trit_vcs::signing::KeyFile;
use trit_vcs::witness::{RunOutput, Witness};

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trit-vcs-handoff-witness-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(root: &Path, path: &str, body: &str) {
    fs::write(root.join(path), body).unwrap();
}

#[test]
fn handoff_carries_and_verifies_commit_witness() {
    let root = temp("repo");
    let out = temp("package");
    let mut repo = Repo::init(&root).unwrap();
    write_file(&root, "a.txt", "alpha\n");
    let mut files = BTreeMap::new();
    files.insert("a.txt".to_string(), b"alpha\n".to_vec());
    let tree = repo.stage(&files, 1_000).unwrap().0;
    let witness = Witness::from_run(
        tree,
        None,
        vec!["cargo".to_string(), "test".to_string()],
        RunOutput::new(0, b"ok".to_vec(), Vec::new(), 1_000, 5),
    )
    .encode();
    let commit = repo
        .commit(CommitRequest {
            message: "带 witness 的交接".to_string(),
            session: "qoder:handoff".to_string(),
            claims: Vec::new(),
            evidence: Vec::new(),
            tags: Vec::new(),
            allow_unclaimed: true,
            witness: Some(witness),
            intent: None,
            parents_override: None,
            now_secs: 1_000,
        })
        .unwrap()
        .id;

    handoff::build(&repo, &commit, &out).unwrap();
    let manifest: Manifest =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let witness_component = manifest
        .components
        .iter()
        .find(|component| component.kind == "witness")
        .expect("交接包必须带 witness 部件");
    let witness_path = witness_component.path.clone();
    assert_eq!(
        witness_component.object,
        repo.commit_at(&commit).unwrap().witness.unwrap().to_hex()
    );
    assert_eq!(handoff::verify(&out, Some(&repo)).unwrap().commit, commit);

    let original = manifest.clone();
    let mut without_witness = manifest;
    without_witness
        .components
        .retain(|component| component.kind != "witness");
    without_witness.package_id = without_witness.recompute_package_id().unwrap().to_hex();
    fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&without_witness).unwrap(),
    )
    .unwrap();
    assert!(
        handoff::verify(&out, None).is_err(),
        "commit 带 witness 时，包缺 witness 部件必须判红"
    );

    fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&original).unwrap(),
    )
    .unwrap();
    fs::write(out.join(&witness_path), b"tampered witness").unwrap();
    assert!(
        handoff::verify(&out, None).is_err(),
        "改掉 witness 字节后交接包必须判红"
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn handoff_carries_matching_accept_receipts() {
    let root = temp("accept-repo");
    let out = temp("accept-package");
    let mut repo = Repo::init(&root).unwrap();
    let mut files = BTreeMap::new();
    files.insert("a.txt".to_string(), b"alpha\n".to_vec());
    let tree = repo.stage(&files, 1_000).unwrap().0;
    let commit = repo
        .commit(CommitRequest {
            message: "带判据回执的交接".to_string(),
            session: "qoder:handoff".to_string(),
            claims: Vec::new(),
            evidence: Vec::new(),
            tags: Vec::new(),
            allow_unclaimed: true,
            witness: None,
            intent: None,
            parents_override: None,
            now_secs: 1_000,
        })
        .unwrap()
        .id;
    let receipt = AcceptReceipt {
        schema: AcceptReceipt::SCHEMA,
        tree,
        base: None,
        session: "qoder:handoff".to_string(),
        claim_ids: Vec::new(),
        outcomes: Vec::new(),
        passed: true,
        at_secs: 1_000,
        signature: None,
    };
    repo.record_accept(&receipt).unwrap();

    handoff::build(&repo, &commit, &out).unwrap();
    let manifest: Manifest =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert!(
        manifest
            .components
            .iter()
            .any(|component| component.kind == "accept-receipt"),
        "交接包必须携带与目标树匹配的 accept 回执"
    );
    assert_eq!(handoff::verify(&out, None).unwrap().commit, commit);
    let pinned = KeyFile::generate().unwrap();
    assert!(
        handoff::verify_with_pinned_keys(&out, None, None, Some(&pinned.public)).is_err(),
        "提供 --accept-key 时，未签名回执必判红"
    );
    assert!(
        handoff::verify_with_trust_store(&out, None, &TrustStore::default()).is_err(),
        "提供外部信任表时，未签名回执也必须判红"
    );

    // 包内字节与清单哈希都自洽，只把回执绑定的父树改错：语义复核必须判红。
    let mut manifest: Manifest =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let index = manifest
        .components
        .iter()
        .position(|component| component.kind == "accept-receipt")
        .unwrap();
    let mut receipt =
        AcceptReceipt::decode(&fs::read(out.join(&manifest.components[index].path)).unwrap())
            .unwrap();
    receipt.base = Some(Hash::of(b"not-the-parent"));
    let bytes = receipt.encode().unwrap();
    let digest = Hash::of(&bytes);
    fs::write(out.join(&manifest.components[index].path), &bytes).unwrap();
    manifest.components[index].object = digest.to_hex();
    manifest.components[index].bytes = bytes.len() as u64;
    manifest.package_id = manifest.recompute_package_id().unwrap().to_hex();
    fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    assert!(
        handoff::verify(&out, None).is_err(),
        "回执绑错父树时交接包必须判红"
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn handoff_carries_and_verifies_signed_accept_receipt() {
    let root = temp("signed-accept-repo");
    let out = temp("signed-accept-package");
    let mut repo = Repo::init(&root).unwrap();
    let mut files = BTreeMap::new();
    files.insert("a.txt".to_string(), b"alpha\n".to_vec());
    let tree = repo.stage(&files, 1_000).unwrap().0;
    let commit = repo
        .commit(CommitRequest {
            message: "带签名判据回执的交接".to_string(),
            session: "qoder:handoff".to_string(),
            claims: Vec::new(),
            evidence: Vec::new(),
            tags: Vec::new(),
            allow_unclaimed: true,
            witness: None,
            intent: None,
            parents_override: None,
            now_secs: 1_000,
        })
        .unwrap()
        .id;

    let key = KeyFile::generate().unwrap();
    let mut keys = TrustStore::default();
    keys.keys.insert(
        key.key_id.clone(),
        TrustEntry {
            key_id: key.key_id.clone(),
            principal: "qoder:auditor".to_string(),
            role: "auditor".to_string(),
            added_at_ms: 1_000,
            public_key: Some(key.public.clone()),
            rotated_from: None,
            revoked_at_ms: None,
            revoke_reason: None,
        },
    );
    keys.save(&root).unwrap();

    let mut receipt = AcceptReceipt {
        schema: AcceptReceipt::SCHEMA,
        tree,
        base: None,
        session: "qoder:handoff".to_string(),
        claim_ids: Vec::new(),
        outcomes: Vec::new(),
        passed: true,
        at_secs: 1_000,
        signature: None,
    };
    receipt.sign(&key, 2_000).unwrap();
    repo.record_accept(&receipt).unwrap();

    handoff::build(&repo, &commit, &out).unwrap();
    assert_eq!(handoff::verify(&out, None).unwrap().commit, commit);
    assert!(
        handoff::verify_with_pinned_keys(&out, None, None, Some(&key.public)).is_ok(),
        "钉住回执公钥后必须能验包"
    );
    let wrong = KeyFile::generate().unwrap();
    assert!(
        handoff::verify_with_pinned_keys(&out, None, None, Some(&wrong.public)).is_err(),
        "钉错回执公钥必须判红"
    );
    let cli = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--accept-key",
            &key.public,
        ])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "{}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let cli_wrong = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--accept-key",
            &wrong.public,
        ])
        .output()
        .unwrap();
    assert!(
        !cli_wrong.status.success(),
        "钉错回执公钥时 CLI 必须判红：{}",
        String::from_utf8_lossy(&cli_wrong.stderr)
    );
    assert!(
        handoff::verify_with_trust_store(&out, None, &keys).is_ok(),
        "用外部信任表必须能验带签名回执"
    );
    assert!(
        handoff::verify_with_required_evidence(&out, None, &keys).is_err(),
        "严格证据模式缺 attestation 必须判红"
    );
    let mut revoked = keys.clone();
    revoked.keys.get_mut(&key.key_id).unwrap().revoked_at_ms = Some(1_999);
    assert!(
        handoff::verify_with_trust_store(&out, None, &revoked).is_err(),
        "外部信任表里签名时已吊销必须判红"
    );
    let trust_file = root.join(".tritvcs").join("keys.json");
    let cli_trust = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--trust-file",
            trust_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_trust.status.success(),
        "CLI 外部信任表必须能验签名回执：{}",
        String::from_utf8_lossy(&cli_trust.stderr)
    );

    // 绕过 CLI 直接写一条坏签名回执：审计必须自己验签并判红。
    let mut bad = receipt.clone();
    bad.signature.as_mut().unwrap().signature = "00".repeat(64);
    repo.record_accept(&bad).unwrap();
    let audit = trit_vcs::audit::status(&repo).unwrap();
    assert!(!audit.ok, "坏签名回执不能审计为绿");
    assert!(
        audit
            .issues
            .iter()
            .any(|issue| issue.kind == "receipt_signature_bad"),
        "审计必须报 receipt_signature_bad：{:?}",
        audit.issues
    );

    let mut manifest: Manifest =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let index = manifest
        .components
        .iter()
        .position(|component| component.kind == "accept-receipt")
        .unwrap();
    let mut receipt =
        AcceptReceipt::decode(&fs::read(out.join(&manifest.components[index].path)).unwrap())
            .unwrap();
    assert!(receipt.signature.is_some(), "回执必须带签名");
    let mut retimed = receipt.clone();
    retimed.signature.as_mut().unwrap().signed_at_ms = 3_000;
    assert!(
        retimed.verify_signature(&key.public).is_err(),
        "签名时间被改后必须验不过"
    );
    receipt.signature.as_mut().unwrap().signature = "00".repeat(64);
    let bytes = receipt.encode().unwrap();
    let digest = Hash::of(&bytes);
    fs::write(out.join(&manifest.components[index].path), &bytes).unwrap();
    manifest.components[index].object = digest.to_hex();
    manifest.components[index].bytes = bytes.len() as u64;
    manifest.package_id = manifest.recompute_package_id().unwrap().to_hex();
    fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    assert!(
        handoff::verify(&out, None).is_err(),
        "回执签名被替换后交接包必须判红"
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn handoff_carries_and_verifies_attestation() {
    let root = temp("attestation-repo");
    let out = temp("attestation-package");
    let mut repo = Repo::init(&root).unwrap();
    let mut files = BTreeMap::new();
    files.insert("a.txt".to_string(), b"attested\n".to_vec());
    let tree = repo.stage(&files, 1_000).unwrap().0;
    let witness = Witness::from_run(
        tree,
        None,
        vec!["cargo".to_string(), "test".to_string()],
        RunOutput::new(0, b"ok".to_vec(), Vec::new(), 1_000, 5),
    )
    .encode();
    let commit = repo
        .commit(CommitRequest {
            message: "带 attestation 的交接".to_string(),
            session: "qoder:handoff".to_string(),
            claims: Vec::new(),
            evidence: Vec::new(),
            tags: Vec::new(),
            allow_unclaimed: true,
            witness: Some(witness.clone()),
            intent: None,
            parents_override: None,
            now_secs: 1_000,
        })
        .unwrap()
        .id;

    let key = KeyFile::generate().unwrap();
    let key_path = root.join("witness.key");
    key.save_new(&key_path).unwrap();
    let mut keys = TrustStore::default();
    keys.keys.insert(
        key.key_id.clone(),
        TrustEntry {
            key_id: key.key_id.clone(),
            principal: "qoder:auditor".to_string(),
            role: "auditor".to_string(),
            added_at_ms: 1_000,
            public_key: Some(key.public.clone()),
            rotated_from: None,
            revoked_at_ms: None,
            revoke_reason: None,
        },
    );
    keys.save(&root).unwrap();
    repo.attest_witness(&commit, &witness, &key_path, "qoder:handoff", 2_000)
        .unwrap();
    let mut receipt = AcceptReceipt {
        schema: AcceptReceipt::SCHEMA,
        tree,
        base: None,
        session: "qoder:handoff".to_string(),
        claim_ids: Vec::new(),
        outcomes: Vec::new(),
        passed: true,
        at_secs: 1_000,
        signature: None,
    };
    receipt.sign(&key, 2_000).unwrap();
    repo.record_accept(&receipt).unwrap();

    handoff::build(&repo, &commit, &out).unwrap();
    let manifest: Manifest =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert!(
        manifest
            .components
            .iter()
            .any(|component| component.kind == "attestation"),
        "交接包必须携带提交的 attestation"
    );
    assert!(
        manifest
            .components
            .iter()
            .any(|component| component.kind == "keys"),
        "交接包必须携带验签用的 keys.json"
    );
    assert_eq!(handoff::verify(&out, None).unwrap().commit, commit);
    assert!(
        handoff::verify_with_attestation_key(&out, None, Some(&key.public)).is_ok(),
        "钉住签发公钥后必须能验包"
    );
    let wrong = KeyFile::generate().unwrap();
    assert!(
        handoff::verify_with_attestation_key(&out, None, Some(&wrong.public)).is_err(),
        "钉错公钥必须判红"
    );
    assert!(
        handoff::verify_with_trust_store(&out, None, &keys).is_ok(),
        "外部信任表必须能验 attestation"
    );
    let mut revoked = keys.clone();
    revoked.keys.get_mut(&key.key_id).unwrap().revoked_at_ms = Some(1_999);
    assert!(
        handoff::verify_with_trust_store(&out, None, &revoked).is_err(),
        "外部信任表里签名时已吊销必须判红"
    );
    let trust_file = root.join(".tritvcs").join("keys.json");
    let versioned_trust_file = root.join("external-trust-v1.json");
    fs::write(
        &versioned_trust_file,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "trit-external-trust-v1",
            "version": 1,
            "trust": &keys,
        }))
        .unwrap(),
    )
    .unwrap();
    let cli_trust = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--trust-file",
            trust_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_trust.status.success(),
        "{}",
        String::from_utf8_lossy(&cli_trust.stderr)
    );
    let cli_required_missing = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--require-external-trust",
        ])
        .output()
        .unwrap();
    assert!(
        !cli_required_missing.status.success(),
        "--require-external-trust 缺信任表必须判红：{}",
        String::from_utf8_lossy(&cli_required_missing.stderr)
    );
    let cli_required_legacy = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--require-external-trust",
            "--trust-file",
            trust_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let legacy_stderr = String::from_utf8_lossy(&cli_required_legacy.stderr);
    assert!(
        !cli_required_legacy.status.success(),
        "严格入口必须拒绝旧式裸 keys.json：{legacy_stderr}"
    );
    assert!(
        legacy_stderr.contains("handoff_trust_file_bad"),
        "严格入口拒绝旧裸文件必须报信任文件错误档：{legacy_stderr}"
    );
    let cli_required = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--require-external-trust",
            "--trust-file",
            versioned_trust_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_required.status.success(),
        "--require-external-trust 配版本化信任表必须通过：{}",
        String::from_utf8_lossy(&cli_required.stderr)
    );
    let bad_schema_file = root.join("external-trust-bad-schema.json");
    fs::write(
        &bad_schema_file,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "trit-external-trust-v2",
            "version": 1,
            "trust": &keys,
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_version_file = root.join("external-trust-bad-version.json");
    fs::write(
        &bad_version_file,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "trit-external-trust-v1",
            "version": 2,
            "trust": &keys,
        }))
        .unwrap(),
    )
    .unwrap();
    let cli_versioned = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--trust-file",
            versioned_trust_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_versioned.status.success(),
        "版本化外部信任文件必须能验包：{}",
        String::from_utf8_lossy(&cli_versioned.stderr)
    );
    let cli_bad_schema = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--trust-file",
            bad_schema_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let bad_schema_stderr = String::from_utf8_lossy(&cli_bad_schema.stderr);
    assert!(
        !cli_bad_schema.status.success(),
        "未知外部信任 schema 必须判红：{bad_schema_stderr}"
    );
    assert!(
        bad_schema_stderr.contains("handoff_trust_file_bad"),
        "坏 schema 必须报信任文件错误档：{bad_schema_stderr}"
    );
    let cli_bad_version = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--trust-file",
            bad_version_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !cli_bad_version.status.success(),
        "未知外部信任版本必须判红：{}",
        String::from_utf8_lossy(&cli_bad_version.stderr)
    );
    assert!(
        handoff::verify_with_required_evidence(&out, None, &keys).is_ok(),
        "带 attestation 与签名回执时严格证据模式必须通过"
    );
    let cli_evidence = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--require-evidence",
            "--trust-file",
            versioned_trust_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_evidence.status.success(),
        "--require-evidence 配信任表必须通过：{}",
        String::from_utf8_lossy(&cli_evidence.stderr)
    );
    let cli_evidence_legacy = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--require-evidence",
            "--trust-file",
            trust_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !cli_evidence_legacy.status.success(),
        "严格证据模式必须拒绝旧式裸 keys.json：{}",
        String::from_utf8_lossy(&cli_evidence_legacy.stderr)
    );
    let cli_evidence_missing_trust = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--require-evidence",
        ])
        .output()
        .unwrap();
    assert!(
        !cli_evidence_missing_trust.status.success(),
        "--require-evidence 缺信任表必须判红：{}",
        String::from_utf8_lossy(&cli_evidence_missing_trust.stderr)
    );
    let cli_both = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--trust-file",
            trust_file.to_str().unwrap(),
            "--attestation-key",
            &key.public,
        ])
        .output()
        .unwrap();
    assert!(
        !cli_both.status.success(),
        "--trust-file 与 --attestation-key 必须互斥：{}",
        String::from_utf8_lossy(&cli_both.stderr)
    );
    let cli = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--attestation-key",
            &key.public,
        ])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "{}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let cli_wrong = Command::new(env!("CARGO_BIN_EXE_trit-vcs"))
        .args([
            "handoff-verify",
            out.to_str().unwrap(),
            "--attestation-key",
            &wrong.public,
        ])
        .output()
        .unwrap();
    assert!(
        !cli_wrong.status.success(),
        "CLI 钉错公钥必须非零：{}",
        String::from_utf8_lossy(&cli_wrong.stderr)
    );

    let original_manifest_bytes = fs::read(out.join("manifest.json")).unwrap();
    let mut strict_manifest: Manifest = serde_json::from_slice(&original_manifest_bytes).unwrap();
    strict_manifest
        .components
        .retain(|component| component.kind != "accept-receipt");
    strict_manifest.package_id = strict_manifest.recompute_package_id().unwrap().to_hex();
    fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&strict_manifest).unwrap(),
    )
    .unwrap();
    assert!(
        handoff::verify_with_required_evidence(&out, None, &keys).is_err(),
        "严格证据模式缺 accept-receipt 必须判红"
    );
    assert!(
        handoff::verify_with_trust_store(&out, None, &keys).is_ok(),
        "非严格模式仍允许只带 attestation 的包"
    );
    fs::write(out.join("manifest.json"), &original_manifest_bytes).unwrap();

    let mut without_keys = manifest.clone();
    without_keys
        .components
        .retain(|component| component.kind != "keys");
    without_keys.package_id = without_keys.recompute_package_id().unwrap().to_hex();
    fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&without_keys).unwrap(),
    )
    .unwrap();
    assert!(
        handoff::verify(&out, None).is_err(),
        "带 attestation 却缺 keys 部件必须判红"
    );
    assert!(
        handoff::verify_with_trust_store(&out, None, &keys).is_ok(),
        "外部信任表不能依赖包内 keys 部件"
    );

    let mut tampered = manifest;
    let index = tampered
        .components
        .iter()
        .position(|component| component.kind == "attestation")
        .unwrap();
    let mut attestation: Attestation =
        serde_json::from_slice(&fs::read(out.join(&tampered.components[index].path)).unwrap())
            .unwrap();
    let last = if attestation.signature.ends_with('0') {
        '1'
    } else {
        '0'
    };
    attestation.signature.pop();
    attestation.signature.push(last);
    let bytes = serde_json::to_vec(&attestation).unwrap();
    let digest = Hash::of(&bytes);
    fs::write(out.join(&tampered.components[index].path), &bytes).unwrap();
    tampered.components[index].object = digest.to_hex();
    tampered.components[index].bytes = bytes.len() as u64;
    tampered.package_id = tampered.recompute_package_id().unwrap().to_hex();
    fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let error = handoff::verify(&out, None).unwrap_err().to_string();
    assert!(
        error.contains("attestation"),
        "改掉 attestation 签名后必须判红：{error}"
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&out);
}
