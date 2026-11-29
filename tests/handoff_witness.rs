//! 交接包必须把提交的 witness 一起搬走，并在离线复核时验树/父树/通过状态。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use trit_vcs::handoff::{self, Manifest};
use trit_vcs::repo::{CommitRequest, Repo};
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
