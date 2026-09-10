use std::{
    fs,
    path::{Path, PathBuf},
};

#[test]
fn crypto_backend_dependencies_do_not_escape_crypto_adapter() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let workspace = manifest.parent().unwrap().parent().unwrap();

    for root in [
        workspace.join("crates"),
        workspace.join("apps"),
        workspace.join("tools"),
    ] {
        inspect_directory(workspace, &root);
    }
}

fn inspect_directory(workspace: &Path, directory: &Path) {
    if !directory.exists() {
        return;
    }

    let relative = directory.strip_prefix(workspace).unwrap();

    if relative.starts_with(Path::new("crates/crypto-adapter")) {
        return;
    }

    if relative.components().any(|component| {
        matches!(
            component.as_os_str().to_str(),
            Some("target" | "node_modules" | "dist")
        )
    }) {
        return;
    }

    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();

        let path = entry.path();

        if path.is_dir() {
            inspect_directory(workspace, &path);

            continue;
        }

        inspect_file(workspace, &path);
    }
}

fn inspect_file(workspace: &Path, path: &Path) {
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();

    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();

    if extension != "rs" && file_name != "Cargo.toml" {
        return;
    }

    let source = fs::read_to_string(path).unwrap();

    let relative = path.strip_prefix(workspace).unwrap();

    if extension == "rs" {
        for forbidden in [
            "credx::",
            "blsful::",
            "bulletproofs_bls::",
            "serde_bare::from_slice::<Presentation",
        ] {
            assert!(
                !source.contains(forbidden),
                "forbidden backend dependency usage `{forbidden}` found outside crypto-adapter in {}",
                relative.display(),
            );
        }
    }

    if file_name == "Cargo.toml" {
        for forbidden in ["credx", "blsful", "bulletproofs-bls"] {
            assert!(
                !source.contains(forbidden),
                "forbidden backend dependency `{forbidden}` declared outside crypto-adapter in {}",
                relative.display(),
            );
        }
    }
}
