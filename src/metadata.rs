//! Reject credential-shaped strings in metadata that may be shared with the store.

pub(crate) fn refusal(text: &str) -> Option<String> {
    if text.contains('\u{2013}') || text.contains('\u{2014}') {
        return Some("Use plain hyphens in metadata.".into());
    }
    let lower = text.to_ascii_lowercase();
    let shapes = [
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "xoxb-",
        "xoxp-",
        "akia",
        "-----begin",
        "aizasy",
    ];
    if shapes.iter().any(|s| lower.contains(s)) {
        return Some("that looks like a credential; metadata must not carry one.".into());
    }
    for word in [
        "password", "passwd", "api key", "api_key", "apikey", "secret", "token",
    ] {
        if let Some(i) = lower.find(word) {
            let rest = lower[i + word.len()..].trim_start();
            if (rest.starts_with('=') || rest.starts_with(':'))
                && rest[1..]
                    .split_whitespace()
                    .next()
                    .is_some_and(|v| v.len() >= 6)
            {
                return Some("that looks like a credential; metadata must not carry one.".into());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::refusal;

    #[test]
    fn rejects_credential_shaped_metadata() {
        assert!(refusal("a \u{2014} b").is_some());
        assert!(refusal("api_key = demo-value").is_some());
        assert!(refusal("Enter a key: reporting API key").is_none());
        assert!(refusal("the token budget is 4096").is_none());
    }
}
