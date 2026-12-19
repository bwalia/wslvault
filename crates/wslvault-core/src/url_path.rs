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
///
/// Leading and trailing slashes are dropped, as the server drops them; an
/// empty path or an empty segment (`a//b`) is refused, as the server would.
pub fn encode_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return Err("path must not be empty".into());
    }
    trimmed
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                return Err(format!("'{raw}' must not contain empty segments"));
            }
            encode(seg, raw)
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|segs| segs.join("/"))
}

/// Encode a single name (a key id, lease id, policy or transit key name) as
/// one URL path segment: a `/` inside it is encoded, not a separator. An
/// empty name is refused: it would address the collection route instead.
pub fn encode_segment(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("name must not be empty".into());
    }
    encode(raw, raw)
}

fn encode(seg: &str, whole: &str) -> Result<String, String> {
    // Checked on the parts a decoding hop could see too: "../x" as one name
    // is sent as "..%2Fx", inert unless something decodes %2F (or treats a
    // backslash as a slash, as WHATWG URLs do) before cleaning dot segments.
    if seg.split(['/', '\\']).any(|p| p == "." || p == "..") {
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
    fn dot_and_empty_segments_are_refused() {
        for p in [
            "../destroy/x",
            "a/../b",
            "a/./b",
            ".",
            "..",
            "a/..",
            "",
            "/",
            "a//b",
        ] {
            assert!(encode_path(p).is_err(), "{p:?}");
        }
        for n in [".", "..", "", "../x", "a/..", "..\\x", "x\\."] {
            assert!(encode_segment(n).is_err(), "{n:?}");
        }
    }

    #[test]
    fn outer_slashes_are_dropped() {
        assert_eq!(encode_path("/app/db/").unwrap(), "app/db");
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
