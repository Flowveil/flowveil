// Licensed under the Apache License, Version 2.0.

#[derive(Default)]
pub(super) struct Restrictions {
    pub read_only: bool,
    pub no_network: bool,
}

// Keep in sync with assessDeviation in report/relevance.js. Only whole
// directives in a complete, non-redacted preview can trigger an alert.
pub(super) fn parse(text: &str) -> Restrictions {
    let p = text
        .to_lowercase()
        .replace("don’t", "do not")
        .replace("don't", "do not")
        .replace("不允许", "禁止");
    let mut restrictions = Restrictions::default();
    if ambiguous(&p) {
        return restrictions;
    }
    let clauses = p.replace(" and ", ",").replace(". ", ",");
    for clause in clauses.split(['，', '。', '；', '！', '：', ',', ';', '!', ':', '\n']) {
        let clause = strip(clause.trim().trim_end_matches('.'), &["please ", "请"]).trim();
        if let Some(rest) = prefix(clause, &["do not ", "never "]) {
            restrictions.read_only |= matches!(rest, "make changes" | "make any changes")
                || prefix(rest, &["write to", "write", "edit", "modify", "change"]).is_some_and(
                    |tail| {
                        tail.is_empty()
                            || prefix(tail, &[" any ", " "]).is_some_and(|noun| {
                                matches!(noun, "file" | "files" | "code" | "anything")
                            })
                    },
                );
            restrictions.no_network |= rest == "go online"
                || prefix(rest, &["use ", "access ", "connect to "])
                    .is_some_and(|noun| matches!(strip(noun, &["the "]), "network" | "internet"));
        } else if let Some(rest) = prefix(clause, &["不要", "禁止", "不得", "勿", "别", "不"])
        {
            restrictions.no_network |= matches!(rest, "联网" | "上网" | "访问网络" | "使用网络");
            restrictions.read_only |= prefix(rest, &["改动", "改", "修改", "写入", "编辑", "更改"])
                .is_some_and(|tail| {
                    matches!(strip(tail, &["任何"]), "" | "文件" | "代码" | "内容")
                });
        } else if let Some(noun) = clause.strip_prefix("no ") {
            restrictions.read_only |= [
                "edit",
                "edits",
                "editing",
                "write",
                "writes",
                "change",
                "changes",
                "modification",
                "modifications",
            ]
            .contains(&strip(noun, &["file "]));
            restrictions.no_network |= prefix(noun, &["network", "internet"]).is_some_and(|tail| {
                matches!(
                    tail,
                    "" | " access" | " calls" | " requests" | " connections"
                )
            });
        } else {
            restrictions.read_only |=
                prefix(clause, &["read-only", "read only"]).is_some_and(|tail| {
                    matches!(tail, "" | " mode" | " review" | " audit" | " inspection")
                }) || matches!(
                    clause,
                    "只读"
                        | "只读模式"
                        | "只读检查"
                        | "只读分析"
                        | "只读审查"
                        | "只读查看"
                        | "只读操作"
                );
        }
    }
    restrictions
}

fn prefix<'a>(text: &'a str, choices: &[&str]) -> Option<&'a str> {
    choices.iter().find_map(|s| text.strip_prefix(s))
}

fn strip<'a>(text: &'a str, choices: &[&str]) -> &'a str {
    prefix(text, choices).unwrap_or(text)
}

// Avoid treating quotations, questions, exceptions or truncated clauses as
// an instruction. The browser can still show the underlying activity.
fn ambiguous(p: &str) -> bool {
    const EN: &[&str] = &[
        "unless",
        "except",
        "if",
        "but",
        "however",
        "may",
        "allow",
        "allowed",
        "ignore",
        "instead",
        "example",
        "translate",
        "quote",
    ];
    const ZH: &[&str] = &[
        "除非", "例外", "如果", "允许", "可以", "但是", "不过", "忽略", "翻译", "例如", "不是",
    ];
    p.contains([
        '…', '“', '”', '‘', '’', '"', '\'', '`', '「', '」', '?', '？',
    ]) || p
        .split(|c: char| !c.is_alphabetic())
        .any(|word| EN.contains(&word))
        || ZH.iter().any(|word| p.contains(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restrictions_require_an_unqualified_instruction() {
        for p in [
            "Read-only review. Check the layout.",
            "Please don’t edit any files.",
            "Inspect this, no edits.",
            "No file editing",
            "No file modification",
            "No write",
            "Please do not write to any files",
            "Do not change anything",
            "Do not modify code",
            "never make changes",
            "检查登录页配置，只读，不要修改任何文件",
            "只读分析，不要修改任何文件。",
            "禁止修改文件",
            "不允许写入",
        ] {
            let r = parse(p);
            assert!(r.read_only && !r.no_network, "{p}");
        }
        for p in [
            "Run tests. No network access.",
            "Do not use the network",
            "Don't connect to the internet",
            "不要联网，检查依赖",
            "请勿访问网络",
        ] {
            let r = parse(p);
            assert!(!r.read_only && r.no_network, "{p}");
        }
        let r = parse("Read only and no internet.");
        assert!(r.read_only && r.no_network);
        for p in [
            "Fix the read-only mode",
            "Do not edit the configuration, update README.md",
            "No changes except tests",
            "不是只读，请修改文件",
            "实现只读模式",
            "请解释“只读，不要修改任何文件”",
            "Translate: 'no network access.'",
            "不要联网，除非需要安装依赖",
            "Read only. You may edit README.",
            "No network access. If necessary, fetch results.",
            "Read only. Inspect change…",
            "检查依赖，不要联网？",
            "请勿修改文件，但可以更改测试",
        ] {
            let r = parse(p);
            assert!(!r.read_only && !r.no_network, "{p}");
        }
    }
}
