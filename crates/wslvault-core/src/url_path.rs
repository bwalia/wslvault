//! Building request URLs from caller-supplied names and paths.
//!
//! URL parsers (the `url` crate behind reqwest, WHATWG `fetch`, httpx) and
//! proxies such as Traefik collapse `.` and `..` segments before the request
//! leaves. So `write("../destroy/prod/db")` would be sent as
//! `POST /v1/secret/destroy/prod/db`, a different route that the server's own
//! `..` check never sees. A `?` or `#` would likewise cut the path short.
//!
//! Every client therefore percent-encodes each segment and refuses `.` and
//! `..` segments. Which characters a path may contain stays the server's call.

/// Encode a `/`-separated path (a secret path) for use in a URL path.
pub fn encode_path(raw: &str) -> Result<String, String> {
    raw.split('/')
        .map(|seg| encode_segment_inner(seg, raw))
        .collect::<Result<Vec<_>, _>>()
        .map(|segs| segs.join("/"))
}

/// Encode a single name (a key id, lease id, policy or transit key name) as
/// one URL path segment: a `/` inside it is encoded, not a separator.
pub fn encode_segment(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("name must not be empty".into());
    }
    encode_segment_inner(raw, raw)
}

fn encode_segment_inner(seg: &str, whole: &str) -> Result<String, String> {
    if seg == "." || seg == ".." {
        return Err(format!("'{whole}' must not contain '.' or '..' segments"));
    }
    // RFC 3986 `pchar` stays as is (so names that work today keep their wire
    // form, e.g. `wslvault:platform-admin`); everything else is encoded.
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_segments_are_refused() {
        for p in ["../destroy/x", "a/../b", "a/./b", ".", "..", "a/.."] {
            assert!(encode_path(p).is_err(), "{p}");
        }
        for n in [".", "..", ""] {
            assert!(encode_segment(n).is_err(), "{n:?}");
        }
    }

    #[test]
    fn reserved_characters_are_encoded() {
        assert_eq!(encode_path("app/db").unwrap(), "app/db");
        assert_eq!(encode_path("a?x#y").unwrap(), "a%3Fx%23y");
        // An already-encoded dot segment stays inert: '%' itself is encoded.
        assert_eq!(encode_path("%2e%2e/x").unwrap(), "%252e%252e/x");
        assert_eq!(encode_path(".env/x..y").unwrap(), ".env/x..y");
        assert_eq!(
            encode_segment("wslvault:platform-admin").unwrap(),
            "wslvault:platform-admin"
        );
        assert_eq!(encode_segment("a b%").unwrap(), "a%20b%25");
        assert_eq!(encode_segment("a/b").unwrap(), "a%2Fb");
        assert_eq!(encode_segment("é").unwrap(), "%C3%A9");
    }

    #[test]
    fn encoded_paths_survive_url_parsing() {
        // What reqwest actually sends must keep every segment we built.
        for raw in ["a?x#y", "%2e%2e/x", "app/db", ".env/x..y"] {
            let built = format!("http://h/v1/secret/data/{}", encode_path(raw).unwrap());
            let url = reqwest::Url::parse(&built).unwrap();
            assert_eq!(url.path(), &built["http://h".len()..], "{raw}");
            assert!(url.query().is_none() && url.fragment().is_none(), "{raw}");
        }
    }
}
