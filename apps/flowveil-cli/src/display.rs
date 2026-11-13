// Licensed under the Apache License, Version 2.0.

use std::fmt::Display;

fn needs_escape(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

/// Keep terminal controls and directional formatting visible without modifying
/// stored evidence. Escape backslashes too so the display remains unambiguous.
pub fn visible(value: impl Display) -> String {
    let raw = value.to_string();
    let mut result = String::with_capacity(raw.len());
    for character in raw.chars() {
        if character == '\\' {
            result.push_str("\\\\");
            continue;
        }
        if needs_escape(character) {
            result.extend(character.escape_unicode());
            continue;
        }
        result.push(character);
    }
    result
}

/// A copyable POSIX-shell argument. Values requiring terminal escapes cannot
/// be copied faithfully, so callers direct the reader to JSON for those cases.
pub fn shell_argument(value: &str) -> Option<String> {
    if value.chars().any(needs_escape) {
        return None;
    }
    Some(format!("'{}'", value.replace('\'', "'\\''")))
}
