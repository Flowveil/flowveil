// Licensed under the Apache License, Version 2.0.

// Display hints only. Never use these labels to group evidence, grant trust
// or replace the executable path used to identify a baseline.
pub(super) fn label(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next()?;
    match name {
        "copilot-runtime"
            if path.contains("/Visual Studio Code.app/Contents/Resources/app/")
                && path.contains("/@microsoft/copilot-sdk-") =>
        {
            Some("GitHub Copilot · VS Code")
        }
        "copilot-language-server"
            if path.contains("/plugins/github-copilot-intellij/copilot-agent/") =>
        {
            if path.contains("/JetBrains/IntelliJIdea") {
                Some("GitHub Copilot · IntelliJ IDEA")
            } else {
                Some("GitHub Copilot · JetBrains")
            }
        }
        "codex"
            if path.ends_with(
                "/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
            ) =>
        {
            Some("Codex · ChatGPT")
        }
        "codex"
            if path.contains("/.codex/packages/app-server-daemon/releases/")
                && path.ends_with("/bin/codex") =>
        {
            Some("Codex · App Server")
        }
        "codex" if path.contains("/node_modules/@openai/codex/") => Some("Codex CLI · npm"),
        "codex" if path.contains("/Codex.app/Contents/Resources/") => Some("Codex · Desktop"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::label;

    #[test]
    fn labels_use_installation_context() {
        assert_eq!(label("/Applications/Visual Studio Code.app/Contents/Resources/app/node_modules.asar.unpacked/@microsoft/copilot-sdk-darwin-arm64/prebuilds/darwin-arm64/copilot-runtime"), Some("GitHub Copilot · VS Code"));
        assert_eq!(label("/Library/Application Support/JetBrains/IntelliJIdea2025.3/plugins/github-copilot-intellij/copilot-agent/native/darwin-arm64/copilot-language-server"),Some("GitHub Copilot · IntelliJ IDEA"));
        assert_eq!(label("/tmp/copilot-runtime"), None);
        assert_eq!(
            label("/tmp/Visual Studio Code.app/Contents/Resources/app/copilot-runtime"),
            None
        );
        assert_eq!(label("/tmp/codex"), None);
        assert_eq!(
            label("/opt/node_modules/@openai/codex/bin/codex"),
            Some("Codex CLI · npm")
        );
        assert_eq!(
            label("/home/demo/.codex/packages/app-server-daemon/releases/v1/bin/codex"),
            Some("Codex · App Server")
        );
    }
}
