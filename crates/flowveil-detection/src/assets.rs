// Licensed under the Apache License, Version 2.0.

//! Path hints for open descriptors. These never assert a read or inspect a file.
use std::path::{Path, PathBuf};

pub fn asset_hint(path: &Path, configured: &[PathBuf]) -> Option<&'static str> {
    if configured.iter().any(|root| path.starts_with(root)) {
        return Some("Configured sensitive path");
    }
    let name = path.file_name()?.to_str()?;
    let hint = match name {
        "credentials" if path.ends_with(".aws/credentials") => "AWS credentials",
        "application_default_credentials.json"
            if path.ends_with("gcloud/application_default_credentials.json") =>
        {
            "Google Cloud credentials"
        }
        "config" if path.ends_with(".kube/config") => "Kubernetes configuration",
        ".git-credentials" | ".netrc" | ".npmrc" | ".pypirc" => "Authentication configuration",
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "id_ed25519_sk" | "id_ecdsa_sk"
            if path.parent()?.ends_with(".ssh") =>
        {
            "SSH key filename"
        }
        ".env" => "Environment file",
        _ if name.starts_with(".env.")
            && !matches!(
                name.rsplit('.').next(),
                Some("example" | "sample" | "template" | "dist")
            ) =>
        {
            "Environment file"
        }
        _ if name.ends_with(".key") || name.ends_with(".p12") || name.ends_with(".pfx") => {
            "Key or certificate filename"
        }
        _ => return None,
    };
    Some(hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_components_and_explicit_roots_without_opening_files() {
        let rules = [PathBuf::from("/private/secrets")];
        for path in [
            "/work/.env",
            "/work/.env.production",
            "/home/.ssh/id_ed25519",
            "/home/.aws/credentials",
            "/home/.kube/config",
            "/private/secrets/key",
            "/private/secrets",
        ] {
            assert!(asset_hint(Path::new(path), &rules).is_some(), "{path}");
        }
        for path in [
            "/work/.env.sample",
            "/work/.env.local.example",
            "/home/.ssh/id_ed25519.pub",
            "/work/id_rsa",
            "/work/credentials",
            "/private/secrets-backup/test",
        ] {
            assert!(asset_hint(Path::new(path), &rules).is_none(), "{path}");
        }
    }
}
