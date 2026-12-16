//! AWS IAM authentication via STS `GetCallerIdentity`.
//!
//! # Flow
//!
//! 1. The client signs an STS `GetCallerIdentity` request using its AWS
//!    credentials (SDK, instance profile, EKS IRSA, etc.).
//! 2. The signed request URL, body, and headers are sent to WSLVault.
//! 3. This module replays the signed request against the real STS endpoint.
//! 4. STS returns the caller's Account, ARN, and UserId — confirming the
//!    caller possesses valid AWS credentials.
//! 5. Optionally, the ARN is compared against a list of bound IAM roles
//!    to restrict which identities may authenticate.
//!
//! This is the same approach used by HashiCorp Vault's `aws` auth method.
//!
//! Only a `GetCallerIdentity` request is forwarded. A signed request is good
//! for about 15 minutes, to whoever holds it; with a server ID configured
//! (`VAULT_AWS_IAM_SERVER_ID_HEADER_VALUE`, Vault's
//! `iam_server_id_header_value`) a request is accepted only if it signs
//! `X-Vault-AWS-IAM-Server-ID` with that value, so a request a client signed
//! for another server cannot be replayed here.

use std::collections::HashMap;

use tracing::info;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for the AWS IAM auth backend.
#[derive(Debug, Clone)]
pub struct AwsIamConfig {
    /// STS endpoint (default: `https://sts.amazonaws.com`).
    pub sts_endpoint: String,

    /// Mapping from AWS account ID → wslvault tenant_id. The only source of
    /// the tenant: an account with no entry cannot log in.
    pub account_tenant_map: HashMap<String, String>,

    /// Default policies assigned to AWS IAM principals.
    pub default_policies: Vec<String>,

    /// Optional list of allowed IAM role ARN patterns (glob).
    /// An empty list means all ARNs are accepted.
    pub bound_iam_role_arns: Vec<String>,

    /// HTTP client timeout for the STS replay call.
    pub sts_timeout_seconds: u64,

    /// When set, a request must sign [`SERVER_ID_HEADER`] with this value.
    /// Unset accepts a request signed for any server.
    pub server_id_header_value: Option<String>,
}

/// The header binding a signed request to one server, as Vault names it.
pub const SERVER_ID_HEADER: &str = "X-Vault-AWS-IAM-Server-ID";

impl Default for AwsIamConfig {
    fn default() -> Self {
        Self {
            sts_endpoint: "https://sts.amazonaws.com".to_string(),
            account_tenant_map: HashMap::new(),
            default_policies: Vec::new(),
            bound_iam_role_arns: Vec::new(),
            sts_timeout_seconds: 10,
            server_id_header_value: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

/// Validates AWS IAM identities by replaying signed STS requests.
pub struct AwsIamManager {
    config: AwsIamConfig,
    http_client: reqwest::Client,
}

/// The result of a successful AWS IAM authentication.
#[derive(Debug, Clone)]
pub struct AwsIamValidationResult {
    /// AWS account ID.
    pub account_id: String,
    /// Full IAM ARN (e.g. `arn:aws:iam::123456789012:role/my-role`).
    pub arn: String,
    /// STS UserId field (role session name for assumed roles).
    #[allow(dead_code)]
    pub user_id: String,
    /// Resolved wslvault tenant_id.
    pub tenant_id: String,
    /// Policies assigned to this identity.
    pub policies: Vec<String>,
    /// Display name derived from the ARN.
    pub display_name: String,
}

#[allow(dead_code)] // wire/DTO type: fields exist for serde and validation, not direct reads
/// Errors from AWS IAM authentication.
#[derive(Debug, thiserror::Error)]
pub enum AwsIamError {
    #[error("STS request failed: {0}")]
    StsRequestFailed(String),

    #[error("STS returned non-200: {status} — {body}")]
    StsNonSuccess { status: u16, body: String },

    #[error("failed to parse STS response: {0}")]
    ParseError(String),

    #[error("IAM role ARN '{arn}' is not in the bound roles list")]
    UnboundRole { arn: String },

    #[error("cannot resolve tenant for AWS account '{account_id}'")]
    UnmappedAccount { account_id: String },

    #[error("missing required header: {0}")]
    MissingHeader(String),

    #[error("invalid request URL: {0}")]
    InvalidUrl(String),

    #[error("failed to build HTTP client for AWS IAM: {0}")]
    HttpClientBuild(String),

    #[error("the signed request is not an STS GetCallerIdentity call")]
    NotGetCallerIdentity,

    #[error("the signed request does not sign this server's {SERVER_ID_HEADER}")]
    ServerIdNotSigned,

    /// STS could not decide: unreachable, timed out, failing (5xx) or
    /// throttling. Nothing about the caller was established.
    #[error("STS unavailable: {0}")]
    StsUnavailable(String),
}

impl AwsIamManager {
    /// Builds a manager, returning an error if the HTTP client cannot be
    /// constructed (e.g. invalid TLS backend). Fails startup cleanly rather
    /// than panicking the process from within a constructor.
    pub fn new(config: AwsIamConfig) -> Result<Self, AwsIamError> {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(config.sts_timeout_seconds))
            .build()
            .map_err(|e| AwsIamError::HttpClientBuild(e.to_string()))?;

        Ok(Self {
            config,
            http_client,
        })
    }

    /// Validates an AWS IAM identity by replaying the signed STS request.
    ///
    /// # Arguments
    ///
    /// * `iam_request_url` — The STS URL (must be `https://sts.amazonaws.com/`)
    /// * `iam_request_body` — Base64-encoded POST body
    /// * `iam_request_headers_json` — JSON-encoded `HashMap<String, String>` of
    ///   signed headers
    /// * `bound_role_arn` — Optional: if non-empty, the STS ARN must match
    pub async fn validate(
        &self,
        iam_request_url: &str,
        iam_request_body: &str,
        iam_request_headers_json: &str,
        bound_role_arn: &str,
    ) -> Result<AwsIamValidationResult, AwsIamError> {
        // The URL must be the configured STS endpoint. A prefix check
        // ("https://sts.") accepted hosts like `sts.attacker.example`, which
        // could answer with any identity it liked.
        if !is_configured_sts_url(iam_request_url, &self.config.sts_endpoint) {
            return Err(AwsIamError::InvalidUrl(format!(
                "URL must point to AWS STS: {iam_request_url}"
            )));
        }

        // Decode the body from base64.
        let body_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, iam_request_body)
                .map_err(|e| AwsIamError::ParseError(format!("base64 decode body: {e}")))?;

        // Parse the signed headers.
        let headers: HashMap<String, String> = serde_json::from_str(iam_request_headers_json)
            .map_err(|e| AwsIamError::ParseError(format!("parse headers JSON: {e}")))?;

        // Whatever else the caller signed, STS would run here with its
        // signature: only the call that reveals who signed it goes out.
        if !is_get_caller_identity(&body_bytes, &headers) {
            return Err(AwsIamError::NotGetCallerIdentity);
        }
        if let Some(server_id) = &self.config.server_id_header_value {
            if !signs_server_id(&headers, server_id) {
                return Err(AwsIamError::ServerIdNotSigned);
            }
        }

        // Replay the signed request to STS. Always a POST, as signed.
        let mut request_builder = self.http_client.post(iam_request_url).body(body_bytes);

        for (key, value) in &headers {
            request_builder = request_builder.header(key.as_str(), value.as_str());
        }

        let sts_response = request_builder.send().await.map_err(transport_error)?;

        let status = sts_response.status().as_u16();
        let response_text = sts_response.text().await.map_err(transport_error)?;

        if status != 200 {
            return Err(sts_refusal(status, response_text));
        }

        // Parse the STS XML response.
        // STS returns XML like:
        // <GetCallerIdentityResponse>
        //   <GetCallerIdentityResult>
        //     <Arn>arn:aws:iam::123456789012:role/my-role</Arn>
        //     <UserId>AROAEXAMPLE:session-name</UserId>
        //     <Account>123456789012</Account>
        //   </GetCallerIdentityResult>
        // </GetCallerIdentityResponse>
        let identity = parse_sts_response(&response_text)?;

        info!(
            account_id = %identity.account,
            arn = %identity.arn,
            user_id = %identity.user_id,
            "AWS IAM identity verified via STS"
        );

        // Check bound role ARN if specified.
        if !bound_role_arn.is_empty() && identity.arn != bound_role_arn {
            return Err(AwsIamError::UnboundRole {
                arn: identity.arn.clone(),
            });
        }

        // Check against configured bound ARN patterns.
        if !self.config.bound_iam_role_arns.is_empty() {
            let arn_allowed = self
                .config
                .bound_iam_role_arns
                .iter()
                .any(|pattern| arn_matches(pattern, &identity.arn));

            if !arn_allowed {
                return Err(AwsIamError::UnboundRole {
                    arn: identity.arn.clone(),
                });
            }
        }

        // The account mapping is the only source of the tenant. Falling back
        // to the caller's claimed tenant let any AWS principal that passed the
        // role check pick whichever tenant it wanted.
        let tenant_id = self
            .config
            .account_tenant_map
            .get(&identity.account)
            .cloned()
            .ok_or_else(|| AwsIamError::UnmappedAccount {
                account_id: identity.account.clone(),
            })?;

        // Derive display name from the ARN.
        let display_name = identity
            .arn
            .rsplit('/')
            .next()
            .unwrap_or(&identity.arn)
            .to_string();

        Ok(AwsIamValidationResult {
            account_id: identity.account,
            arn: identity.arn,
            user_id: identity.user_id,
            tenant_id,
            policies: self.config.default_policies.clone(),
            display_name,
        })
    }
}

// ---------------------------------------------------------------------------
// STS response parsing
// ---------------------------------------------------------------------------

struct StsIdentity {
    arn: String,
    user_id: String,
    account: String,
}

/// Parses the XML response from STS `GetCallerIdentity`.
///
/// Uses simple string scanning instead of a full XML parser to avoid adding
/// a dependency.  The STS response format is well-defined and stable.
fn parse_sts_response(xml: &str) -> Result<StsIdentity, AwsIamError> {
    let arn = extract_xml_tag(xml, "Arn")
        .ok_or_else(|| AwsIamError::ParseError("missing <Arn> in STS response".into()))?;
    let user_id = extract_xml_tag(xml, "UserId")
        .ok_or_else(|| AwsIamError::ParseError("missing <UserId> in STS response".into()))?;
    let account = extract_xml_tag(xml, "Account")
        .ok_or_else(|| AwsIamError::ParseError("missing <Account> in STS response".into()))?;

    Ok(StsIdentity {
        arn,
        user_id,
        account,
    })
}

/// Extracts the text content of a simple XML element: `<Tag>content</Tag>`.
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

/// Simple glob-style ARN matching.
/// Supports `*` as a wildcard anywhere in the pattern.
fn arn_matches(pattern: &str, arn: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return arn.starts_with(prefix);
    }
    pattern == arn
}

/// Whether `url` names the same scheme, host and port as the configured STS
/// endpoint, at its root: STS also reads an action from the query string.
fn is_configured_sts_url(url: &str, endpoint: &str) -> bool {
    let (Ok(u), Ok(e)) = (reqwest::Url::parse(url), reqwest::Url::parse(endpoint)) else {
        return false;
    };
    u.scheme() == "https"
        && u.username().is_empty()
        && u.password().is_none()
        && u.host_str() == e.host_str()
        && u.port_or_known_default() == e.port_or_known_default()
        && u.path() == "/"
        && u.query().is_none()
        && u.fragment().is_none()
}

/// Every value of the header `name`, in whatever case the caller wrote it.
fn header_values<'a>(headers: &'a HashMap<String, String>, name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Whether the request is STS `GetCallerIdentity` and nothing else: a form
/// whose only parameters are that action and STS's one API version, framed
/// as the body it carries.
fn is_get_caller_identity(body: &[u8], headers: &HashMap<String, String>) -> bool {
    let is_form = match header_values(headers, "content-type")[..] {
        [content_type] => content_type.split(';').next().is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        }),
        _ => false,
    };
    // The headers are forwarded as given: a length longer than the body, or
    // a transfer encoding, left STS waiting for bytes that never came, and
    // the timeout read as an STS outage anyone could cause. A length that
    // matches stays (the Go SDK v1 signs it).
    let is_framed_as_sent = header_values(headers, "transfer-encoding").is_empty()
        && match header_values(headers, "content-length")[..] {
            [] => true,
            [length] => length == body.len().to_string(),
            _ => false,
        };
    let mut params: Vec<&[u8]> = body.split(|b| *b == b'&').collect();
    params.sort_unstable();
    is_form
        && is_framed_as_sent
        && params
            == [
                b"Action=GetCallerIdentity".as_slice(),
                b"Version=2011-06-15",
            ]
}

/// Whether the request carries [`SERVER_ID_HEADER`] once, with `expected`,
/// and its SigV4 `Authorization` header lists it in `SignedHeaders`, so STS
/// refuses the request if the value was added or changed after signing.
fn signs_server_id(headers: &HashMap<String, String>, expected: &str) -> bool {
    let (values, authorization) = (
        header_values(headers, SERVER_ID_HEADER),
        header_values(headers, "authorization"),
    );
    let ([value], [authorization]) = (&values[..], &authorization[..]) else {
        return false;
    };
    *value == expected
        && sigv4_signed_headers(authorization).is_some_and(|names| {
            names
                .split(';')
                .any(|name| name.eq_ignore_ascii_case(SERVER_ID_HEADER))
        })
}

/// The `SignedHeaders` list of a SigV4 `Authorization` header:
/// `AWS4-HMAC-SHA256 Credential=…, SignedHeaders=a;b;…, Signature=…`.
///
/// `None` unless the header is exactly that: the algorithm, then the three
/// parameters, each once, separated by commas and spaces only. The header
/// is not itself signed, so a replayer can rewrite it; read loosely (another
/// separator, a second list, a key in another case), the list checked here
/// could differ from the one STS verifies the signature with.
fn sigv4_signed_headers(authorization: &str) -> Option<&str> {
    let params = authorization.strip_prefix("AWS4-HMAC-SHA256 ")?;
    let (mut credential, mut signed_headers, mut signature) = (None, None, None);
    for param in params.split(',') {
        let param = param.trim_matches(' ');
        if param.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let (key, value) = param.split_once('=')?;
        let slot = match key {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut signed_headers,
            "Signature" => &mut signature,
            _ => return None,
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }
    credential.and(signature).and(signed_headers)
}

/// A failed exchange with STS: an outage when STS could not be reached or
/// did not answer in time; otherwise the caller's request is at fault (a
/// header reqwest cannot send, say).
fn transport_error(e: reqwest::Error) -> AwsIamError {
    if e.is_connect() || e.is_timeout() {
        AwsIamError::StsUnavailable(e.to_string())
    } else {
        AwsIamError::StsRequestFailed(e.to_string())
    }
}

/// STS's answer other than 200: an outage when STS is failing (5xx) or
/// throttling (429, or a 400 `Throttling`), otherwise a refusal of the
/// caller's request.
fn sts_refusal(status: u16, body: String) -> AwsIamError {
    let throttled = status == 429
        || (status == 400 && extract_xml_tag(&body, "Code").as_deref() == Some("Throttling"));
    if status >= 500 || throttled {
        AwsIamError::StsUnavailable(format!("{status}: {body}"))
    } else {
        AwsIamError::StsNonSuccess { status, body }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing listens here, so a request that passes every check fails to
    /// reach STS: `StsUnavailable` means "accepted", and no test calls AWS.
    const NO_STS: &str = "https://127.0.0.1:1";
    const GET_CALLER_IDENTITY: &str = "Action=GetCallerIdentity&Version=2011-06-15";
    const FORM: &str = "application/x-www-form-urlencoded; charset=utf-8";
    const SIGNED_WITH_SERVER_ID: &str = "AWS4-HMAC-SHA256 \
        Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, \
        SignedHeaders=content-type;host;x-amz-date;x-vault-aws-iam-server-id, \
        Signature=0123abcd";
    const SIGNED_WITHOUT_SERVER_ID: &str = "AWS4-HMAC-SHA256 \
        Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, \
        SignedHeaders=content-type;host;x-amz-date, Signature=0123abcd";

    fn manager(server_id: Option<&str>) -> AwsIamManager {
        AwsIamManager::new(AwsIamConfig {
            sts_endpoint: NO_STS.into(),
            server_id_header_value: server_id.map(String::from),
            sts_timeout_seconds: 2,
            ..AwsIamConfig::default()
        })
        .unwrap()
    }

    async fn refusal(
        manager: &AwsIamManager,
        url: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> AwsIamError {
        let body = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, body);
        let headers: HashMap<_, _> = headers.iter().copied().collect();
        manager
            .validate(url, &body, &serde_json::to_string(&headers).unwrap(), "")
            .await
            .expect_err("no request reaches a real STS here")
    }

    fn accepted(err: &AwsIamError) -> bool {
        matches!(err, AwsIamError::StsUnavailable(_))
    }

    #[tokio::test]
    async fn only_get_caller_identity_is_forwarded() {
        let m = manager(None);
        let url = &format!("{NO_STS}/");
        let form = [("Content-Type", FORM)];

        let err = refusal(&m, url, GET_CALLER_IDENTITY, &form).await;
        assert!(accepted(&err), "{err}");
        let err = refusal(
            &m,
            url,
            "Version=2011-06-15&Action=GetCallerIdentity",
            &form,
        )
        .await;
        assert!(accepted(&err), "parameter order is the signer's: {err}");
        let err = refusal(
            &m,
            url,
            GET_CALLER_IDENTITY,
            &[("content-type", "application/x-www-form-urlencoded")],
        )
        .await;
        assert!(accepted(&err), "{err}");

        for body in [
            "Action=AssumeRole&Version=2011-06-15&RoleArn=arn:aws:iam::1:role/r&RoleSessionName=s",
            "Action=GetCallerIdentity&Version=2011-06-15&Action=AssumeRole",
            "Action=GetCallerIdentity&Version=2011-06-15&",
            "Action=GetCallerIdentity",
            "",
        ] {
            let err = refusal(&m, url, body, &form).await;
            assert!(
                matches!(err, AwsIamError::NotGetCallerIdentity),
                "{body}: {err}"
            );
        }
        // A length that matches the body is forwarded: the Go SDK v1 signs it.
        let length = GET_CALLER_IDENTITY.len().to_string();
        let err = refusal(
            &m,
            url,
            GET_CALLER_IDENTITY,
            &[("Content-Type", FORM), ("Content-Length", &length)],
        )
        .await;
        assert!(accepted(&err), "{err}");

        // Any other framing would leave STS waiting for bytes that never come.
        for headers in [
            &[][..],
            &[("Content-Type", "application/x-amz-json-1.1")][..],
            &[("Content-Type", FORM), ("content-type", FORM)][..],
            &[("Content-Type", FORM), ("Content-Length", "1000")][..],
            &[("Content-Type", FORM), ("content-length", "42")][..],
            &[
                ("Content-Type", FORM),
                ("Content-Length", "43"),
                ("content-length", "43"),
            ][..],
            &[("Content-Type", FORM), ("Transfer-Encoding", "chunked")][..],
        ] {
            let err = refusal(&m, url, GET_CALLER_IDENTITY, headers).await;
            assert!(
                matches!(err, AwsIamError::NotGetCallerIdentity),
                "{headers:?}: {err}"
            );
        }

        // STS also reads an action from the query string.
        let err = refusal(
            &m,
            &format!("{NO_STS}/?Action=AssumeRole"),
            GET_CALLER_IDENTITY,
            &form,
        )
        .await;
        assert!(matches!(err, AwsIamError::InvalidUrl(_)), "{err}");
    }

    #[tokio::test]
    async fn a_configured_server_id_must_be_signed_with_its_value() {
        let url = &format!("{NO_STS}/");
        let request = |id: Option<(&'static str, &'static str)>, auth: &'static str| {
            let mut h = vec![("Content-Type", FORM), ("Authorization", auth)];
            h.extend(id);
            h
        };
        let server_id = (SERVER_ID_HEADER, "vault.example.com");
        let ours = Some(server_id);

        // Unset: a request signed for any server is accepted, as before.
        let err = refusal(
            &manager(None),
            url,
            GET_CALLER_IDENTITY,
            &request(None, SIGNED_WITHOUT_SERVER_ID),
        )
        .await;
        assert!(accepted(&err), "{err}");

        let m = manager(Some("vault.example.com"));
        let err = refusal(
            &m,
            url,
            GET_CALLER_IDENTITY,
            &request(ours, SIGNED_WITH_SERVER_ID),
        )
        .await;
        assert!(accepted(&err), "{err}");
        let lower = Some(("x-vault-aws-iam-server-id", "vault.example.com"));
        let err = refusal(
            &m,
            url,
            GET_CALLER_IDENTITY,
            &request(lower, SIGNED_WITH_SERVER_ID),
        )
        .await;
        assert!(accepted(&err), "header names are case-insensitive: {err}");

        let mut duplicated = request(ours, SIGNED_WITH_SERVER_ID);
        duplicated.push(("x-vault-aws-iam-server-id", "vault.example.com"));
        let mut two_lists = request(ours, SIGNED_WITH_SERVER_ID);
        two_lists[1].1 =
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, \
            SignedHeaders=content-type;host, SignedHeaders=x-vault-aws-iam-server-id, Signature=0";
        for (why, headers) in [
            ("missing", request(None, SIGNED_WITH_SERVER_ID)),
            (
                "another server's",
                request(
                    Some((SERVER_ID_HEADER, "other.example.com")),
                    SIGNED_WITH_SERVER_ID,
                ),
            ),
            ("not signed", request(ours, SIGNED_WITHOUT_SERVER_ID)),
            ("given twice", duplicated),
            ("two SignedHeaders", two_lists),
            ("no Authorization", vec![("Content-Type", FORM), server_id]),
            (
                "tab, then a list after junk",
                request(ours, LOOSE_SEPARATOR),
            ),
            (
                "the real list's key in lowercase",
                request(ours, LOWERCASE_KEY),
            ),
            ("a list after an unknown key", request(ours, JUNK_KEY)),
        ] {
            let err = refusal(&m, url, GET_CALLER_IDENTITY, &headers).await;
            assert!(
                matches!(err, AwsIamError::ServerIdNotSigned),
                "{why}: {err}"
            );
        }
    }

    // Each would pass a reader that looks for any `SignedHeaders=` naming the
    // server ID, while the list STS verifies the signature with omits it.
    const LOOSE_SEPARATOR: &str = "AWS4-HMAC-SHA256 \
        Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request,\tSignedHeaders=content-type;host;x-amz-date, \
        Signature=abc, X SignedHeaders=x-vault-aws-iam-server-id";
    const LOWERCASE_KEY: &str = "AWS4-HMAC-SHA256 \
        Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, \
        signedheaders=content-type;host;x-amz-date, \
        SignedHeaders=x-vault-aws-iam-server-id, Signature=abc";
    const JUNK_KEY: &str = "AWS4-HMAC-SHA256 \
        Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, \
        SignedHeaders=content-type;host;x-amz-date, \
        Junk=x SignedHeaders=x-vault-aws-iam-server-id, Signature=abc";

    #[test]
    fn the_signed_headers_list_is_read_as_strictly_as_sts_reads_it() {
        assert_eq!(
            sigv4_signed_headers(SIGNED_WITH_SERVER_ID),
            Some("content-type;host;x-amz-date;x-vault-aws-iam-server-id")
        );
        assert_eq!(
            sigv4_signed_headers("AWS4-HMAC-SHA256 Signature=s,SignedHeaders=host,Credential=c"),
            Some("host"),
            "order and the space after a comma are the signer's"
        );
        // The list is the `SignedHeaders` value, not wherever the name appears.
        let elsewhere = "AWS4-HMAC-SHA256 Credential=x-vault-aws-iam-server-id, \
            SignedHeaders=content-type;host, Signature=x-vault-aws-iam-server-id";
        assert_eq!(sigv4_signed_headers(elsewhere), Some("content-type;host"));
        let headers = HashMap::from([
            ("Authorization".to_string(), elsewhere.to_string()),
            (
                SERVER_ID_HEADER.to_string(),
                "vault.example.com".to_string(),
            ),
        ]);
        assert!(!signs_server_id(&headers, "vault.example.com"));

        for authorization in [
            LOOSE_SEPARATOR,
            LOWERCASE_KEY,
            JUNK_KEY,
            "aws4-hmac-sha256 Credential=c, SignedHeaders=host, Signature=s",
            "AWS4-ECDSA-P256-SHA256 Credential=c, SignedHeaders=host, Signature=s",
            "AWS4-HMAC-SHA256 Credential=c, SignedHeaders=host",
            "AWS4-HMAC-SHA256 Credential=c, Credential=c, SignedHeaders=host, Signature=s",
            "AWS4-HMAC-SHA256 Credential=c, SignedHeaders=host, Signature=s,",
            "AWS4-HMAC-SHA256 Credential=c, SignedHeaders=host\u{0}, Signature=s",
            "AWS4-HMAC-SHA256 Credential=c, SignedHeaders=host, Signature",
            // A space inside a parameter: read loosely, the list would run on.
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date SignedHeaders=x;x-vault-aws-iam-server-id, \
             Signature=abc",
        ] {
            assert_eq!(
                sigv4_signed_headers(authorization),
                None,
                "{authorization:?}"
            );
        }
    }

    #[test]
    fn only_an_outage_is_reported_as_one() {
        for (status, body) in [
            (500, "<Error><Code>InternalFailure</Code></Error>"),
            (503, ""),
            (429, ""),
            (
                400,
                "<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code>\
                <Message>Rate exceeded</Message></Error></ErrorResponse>",
            ),
        ] {
            let err = sts_refusal(status, body.into());
            assert!(
                matches!(err, AwsIamError::StsUnavailable(_)),
                "{status}: {err}"
            );
        }
        for (status, body) in [
            (403, "<Error><Code>SignatureDoesNotMatch</Code></Error>"),
            (403, "<Error><Code>InvalidClientTokenId</Code></Error>"),
            (
                400,
                "<Error><Code>MissingAuthenticationToken</Code></Error>",
            ),
            (400, "<Error><Message>Throttling</Message></Error>"),
        ] {
            let err = sts_refusal(status, body.into());
            assert!(
                matches!(err, AwsIamError::StsNonSuccess { .. }),
                "{status}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn sts_out_of_reach_is_an_outage_but_an_unsendable_header_is_not() {
        let url = &format!("{NO_STS}/");
        let err = refusal(
            &manager(None),
            url,
            GET_CALLER_IDENTITY,
            &[("Content-Type", FORM)],
        )
        .await;
        assert!(
            matches!(err, AwsIamError::StsUnavailable(_)),
            "unreachable: {err}"
        );

        // Accepts the connection and never answers.
        let hung = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hung_sts = format!("https://{}", hung.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((conn, _)) = hung.accept().await {
                held.push(conn);
            }
        });
        let slow = AwsIamManager::new(AwsIamConfig {
            sts_endpoint: hung_sts.clone(),
            sts_timeout_seconds: 1,
            ..AwsIamConfig::default()
        })
        .unwrap();
        let err = refusal(
            &slow,
            &format!("{hung_sts}/"),
            GET_CALLER_IDENTITY,
            &[("Content-Type", FORM)],
        )
        .await;
        assert!(
            matches!(err, AwsIamError::StsUnavailable(_)),
            "timed out: {err}"
        );

        for header in [("bad header", "x"), ("X-Amz-Date", "line\nbreak")] {
            let err = refusal(
                &manager(None),
                url,
                GET_CALLER_IDENTITY,
                &[("Content-Type", FORM), header],
            )
            .await;
            assert!(
                matches!(err, AwsIamError::StsRequestFailed(_)),
                "{header:?}: {err}"
            );
        }
    }

    #[test]
    fn only_the_configured_sts_host_is_accepted() {
        let sts = "https://sts.amazonaws.com";
        assert!(is_configured_sts_url("https://sts.amazonaws.com/", sts));
        assert!(!is_configured_sts_url("https://sts.attacker.example/", sts));
        assert!(!is_configured_sts_url(
            "https://sts.amazonaws.com.attacker.example/",
            sts
        ));
        assert!(!is_configured_sts_url(
            "https://x@sts.attacker.example/",
            sts
        ));
        assert!(!is_configured_sts_url("http://sts.amazonaws.com/", sts));
        assert!(!is_configured_sts_url(
            "https://sts.amazonaws.com:8443/",
            sts
        ));
        assert!(is_configured_sts_url("https://sts.amazonaws.com", sts));
        assert!(!is_configured_sts_url("https://sts.amazonaws.com/x", sts));
        assert!(!is_configured_sts_url(
            "https://sts.amazonaws.com/?Action=AssumeRole",
            sts
        ));
        assert!(!is_configured_sts_url("https://sts.amazonaws.com/#f", sts));
    }

    #[test]
    fn parse_sts_response_valid_xml() {
        let xml = r#"
        <GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
          <GetCallerIdentityResult>
            <Arn>arn:aws:iam::123456789012:role/my-role</Arn>
            <UserId>AROAEXAMPLE:session-name</UserId>
            <Account>123456789012</Account>
          </GetCallerIdentityResult>
        </GetCallerIdentityResponse>
        "#;

        let identity = parse_sts_response(xml).unwrap();
        assert_eq!(identity.arn, "arn:aws:iam::123456789012:role/my-role");
        assert_eq!(identity.user_id, "AROAEXAMPLE:session-name");
        assert_eq!(identity.account, "123456789012");
    }

    #[test]
    fn parse_sts_response_missing_arn_returns_error() {
        let xml = "<GetCallerIdentityResponse><GetCallerIdentityResult><UserId>x</UserId><Account>y</Account></GetCallerIdentityResult></GetCallerIdentityResponse>";
        assert!(parse_sts_response(xml).is_err());
    }

    #[test]
    fn arn_matches_exact() {
        assert!(arn_matches(
            "arn:aws:iam::123456789012:role/my-role",
            "arn:aws:iam::123456789012:role/my-role"
        ));
        assert!(!arn_matches(
            "arn:aws:iam::123456789012:role/my-role",
            "arn:aws:iam::123456789012:role/other"
        ));
    }

    #[test]
    fn arn_matches_wildcard_suffix() {
        assert!(arn_matches(
            "arn:aws:iam::123456789012:role/*",
            "arn:aws:iam::123456789012:role/anything"
        ));
        assert!(!arn_matches(
            "arn:aws:iam::123456789012:role/*",
            "arn:aws:iam::999999999999:role/anything"
        ));
    }

    #[test]
    fn arn_matches_star_matches_all() {
        assert!(arn_matches("*", "arn:aws:iam::123:role/x"));
    }
}
