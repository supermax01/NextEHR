use reqwest::Url;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct SsrfPolicy {
    pub allow_loopback_http: bool,
}

impl SsrfPolicy {
    pub const STRICT_HTTPS: Self = Self {
        allow_loopback_http: false,
    };

    pub const SYNTHETIC_WITH_LOOPBACK: Self = Self {
        allow_loopback_http: true,
    };
}

pub fn is_loopback_host_or_ip(host: &str) -> bool {
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn is_disallowed_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    let octets = v4.octets();
    let is_loopback = v4.is_loopback(); // 127.0.0.0/8
    if is_loopback {
        return !allow_loopback;
    }
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]); // 100.64.0.0/10
    v4.is_private()
        || v4.is_link_local() // 169.254.0.0/16 IMDS
        || v4.is_unspecified() // 0.0.0.0/8
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
}

fn is_disallowed_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_disallowed_ipv4(mapped_v4, allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
            let is_discard = segs == [0, 0, 0, 0, 0, 0, 0, 0];
            v6 == Ipv6Addr::UNSPECIFIED
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_discard
        }
    }
}

/// Validates scheme, userinfo, fragment, and DNS resolution (defending against SSRF & DNS rebinding).
pub async fn validate_and_resolve_url(
    raw_url: &str,
    policy: &SsrfPolicy,
) -> Result<(Url, String, SocketAddr), String> {
    let url = Url::parse(raw_url.trim()).map_err(|e| format!("Invalid URL: {}", e))?;
    if url.fragment().is_some() {
        return Err("URL fragments are prohibited".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Embedded URL credentials are prohibited".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?
        .to_string();
    let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
    let is_loopback_target = is_loopback_host_or_ip(&clean_host);

    match url.scheme() {
        "https" => {}
        "http" if policy.allow_loopback_http && is_loopback_target => {}
        "http" => {
            return Err("HTTPS required for outbound requests".to_string());
        }
        other => {
            return Err(format!("Unsupported URL scheme '{}'", other));
        }
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| "Unable to determine URL port".to_string())?;

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean_host.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for '{}': {}", clean_host, e))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No IP addresses resolved for '{}'", clean_host));
    }

    let allow_loopback_ip = policy.allow_loopback_http && is_loopback_target;
    for addr in &addrs {
        if is_disallowed_ip(addr.ip(), allow_loopback_ip) {
            return Err(format!(
                "Refused outbound request to disallowed IP '{}' for host '{}'",
                addr.ip(),
                clean_host
            ));
        }
    }

    Ok((url, clean_host, addrs[0]))
}

async fn read_bounded_json(mut resp: reqwest::Response, max_bytes: usize) -> Result<Value, String> {
    if !resp.status().is_success() {
        return Err(format!("Upstream HTTP {}", resp.status().as_u16()));
    }
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "Upstream response exceeds {} byte limit",
            max_bytes
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading upstream body: {}", e))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "Upstream response exceeds {} byte limit",
                max_bytes
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<Value>(&buf).map_err(|e| format!("Invalid upstream JSON: {}", e))
}

fn build_pinned_client(host: &str, pinned_addr: SocketAddr) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .resolve(host, pinned_addr)
        .build()
        .map_err(|e| format!("HTTP client build error: {}", e))
}

pub async fn fetch_json_bounded(
    raw_url: &str,
    policy: &SsrfPolicy,
    max_bytes: usize,
) -> Result<Value, String> {
    let (url, host, pinned_addr) = validate_and_resolve_url(raw_url, policy).await?;
    let client = build_pinned_client(&host, pinned_addr)?;
    let resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("Outbound GET failed: {}", e))?;
    read_bounded_json(resp, max_bytes).await
}

pub async fn post_form_json_bounded(
    raw_url: &str,
    form: &[(&str, &str)],
    policy: &SsrfPolicy,
    max_bytes: usize,
) -> Result<Value, String> {
    let (url, host, pinned_addr) = validate_and_resolve_url(raw_url, policy).await?;
    let client = build_pinned_client(&host, pinned_addr)?;
    let resp = client
        .post(url)
        .header("Accept", "application/json")
        .form(form)
        .send()
        .await
        .map_err(|e| format!("Outbound form POST failed: {}", e))?;
    read_bounded_json(resp, max_bytes).await
}
