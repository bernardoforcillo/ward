//! Neutralize untrusted text (package names, paths, licenses, advisory summaries) before it
//! reaches a terminal, a CI log or a Markdown document.

use crate::sbom::native::util::without_userinfo;
use crate::sbom::purl::percent_decode;

/// Characters that can move the cursor, start a new line or reorder the text around them:
/// C0/C1 controls (including newlines and ESC), Unicode line separators and bidi controls.
fn is_control(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Make untrusted `value` safe to print on one terminal or CI log line.
///
/// Control characters become `_`, so the value can neither send escape codes nor start a line of
/// its own (`::error::` workflow commands). The `##[` and `##vso[` commands, which GitHub Actions
/// and Azure Pipelines recognize anywhere in a line, are broken up.
pub fn terminal(value: &str) -> String {
    let safe: String = value
        .chars()
        .map(|c| if is_control(c) { '_' } else { c })
        .collect();
    if safe.contains("##") {
        safe.replace("##[", "#_[").replace("##vso[", "#_vso[")
    } else {
        safe
    }
}

/// `text` without the user name and password of every URL in it, also when the URL is
/// percent-encoded, as in the qualifiers of a package URL. Such a text is returned decoded.
pub fn without_credentials(text: &str) -> String {
    let text = without_userinfo(text);
    let decoded = percent_decode(&text);
    let clean = without_userinfo(&decoded);
    if clean == decoded { text } else { clean }
}

/// Render untrusted `value` as a Markdown code span that is also safe inside a table cell.
///
/// Links, mentions and HTML stay inert in a code span, and the characters that could end the span,
/// the cell or the line become `_`. An empty value stays empty.
pub fn markdown_code(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let safe: String = value
        .chars()
        .map(|c| {
            if is_control(c) || matches!(c, '`' | '|' | '<' | '>') {
                '_'
            } else {
                c
            }
        })
        .collect();
    format!("`{safe}`")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_text_stays_on_one_line_without_escape_codes() {
        assert_eq!(
            terminal("a\n::error::x\r\u{1b}[2J\u{9b}K\u{202e}b"),
            "a_::error::x__[2J_K_b"
        );
        assert_eq!(terminal("x ##[error]y ##vso[z"), "x #_[error]y #_vso[z");
        assert_eq!(terminal("@scope/pkg 1.0 — ü"), "@scope/pkg 1.0 — ü");
    }

    #[test]
    fn credentials_are_removed_from_plain_and_encoded_urls() {
        for (raw, clean) in [
            ("https://u:SECRET@h/a", "https://h/a"),
            ("https://u:SECRET%2Fx@h/a%20b", "https://h/a%20b"),
            (
                "pkg:npm/a@1?vcs_url=git%2Bhttps:%2F%2Fu:SECRET%40h%2Fa",
                "pkg:npm/a@1?vcs_url=git+https://h/a",
            ),
            ("pkg:npm/%40s/a@1%2B2", "pkg:npm/%40s/a@1%2B2"),
        ] {
            assert_eq!(without_credentials(raw), clean);
        }
    }

    #[test]
    fn markdown_code_cannot_be_closed_from_inside() {
        assert_eq!(markdown_code("a`b|c\n<img src=x>"), "`a_b_c__img src=x_`");
        assert_eq!(markdown_code(""), "");
        assert_eq!(markdown_code("C:\\app (1)"), "`C:\\app (1)`");
    }
}
