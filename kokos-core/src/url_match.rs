//! Domain matching for the browser interface. Strict eTLD+1
//! equality via the compiled-in public-suffix list — never a
//! "last two labels" heuristic, which would merge `a.co.uk` with `b.co.uk`
//! and split nothing under `github.io`.
//!
//! No URL crate: the input is one field value or one browser-supplied URL, so
//! a small hand-rolled host extractor keeps kokos-core's dependency surface
//! flat. It is deliberately strict — anything it cannot read is `None`, and
//! the caller answers `invalid_url`. Internationalized names go through `idna`
//! so every host here is in the ASCII form browsers report.

/// `host` the way a browser spells it: lowercased, and an internationalized
/// name in its punycode form (`bücher.de` -> `xn--bcher-kva.de`). Two hosts
/// match only when these forms are equal, so a look-alike never does. An ASCII
/// host needs no conversion and is only lowercased. `None` when the name has
/// no valid ASCII form; the URL deny list keeps characters that map to `@`,
/// `:` or `/` (full-width ones) from slipping past the authority parsing.
pub(crate) fn ascii_host(host: &str) -> Option<String> {
    if host.is_ascii() {
        return Some(host.to_ascii_lowercase());
    }
    let ascii = idna::domain_to_ascii_cow(host.as_bytes(), idna::AsciiDenyList::URL).ok()?;
    // A full-width dot only becomes the root dot in the conversion.
    let ascii = ascii.trim_end_matches('.');
    (!ascii.is_empty()).then(|| ascii.to_string())
}

/// Lowercased ASCII host with scheme, userinfo, port, path, query and fragment
/// stripped. A port must be empty or decimal `0..=65535`, else `None`. Both `/` and `\` terminate the authority (WHATWG "special
/// scheme" rule: real browsers treat a backslash exactly like a forward
/// slash for http(s)/ws(s) authorities), so a backslash-obfuscated authority
/// cannot be smuggled through as userinfo. IPv6 literals keep their brackets
/// so they never look like labels; an unterminated `[...` literal (missing
/// `]`) yields `None` rather than a truncated, bogus host.
pub fn host_of(url: &str) -> Option<String> {
    let s = url.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return None;
    }
    let rest = match s.split_once("://") {
        Some((scheme, rest)) => {
            let scheme = scheme.to_ascii_lowercase();
            if scheme != "http" && scheme != "https" && scheme != "ws" && scheme != "wss" {
                return None;
            }
            rest
        }
        None => {
            if s.contains(':') && !s.starts_with('[') {
                return None;
            }
            s
        }
    };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let authority = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let (host, port) = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => {
                let (h, after) = authority.split_at(end + 1);
                match after.strip_prefix(':') {
                    Some(p) => (h, p),
                    None if after.is_empty() => (h, ""),
                    None => return None,
                }
            }
            None => return None,
        }
    } else {
        authority.split_once(':').unwrap_or((authority, ""))
    };
    // An empty port (`host:`) is allowed; anything else must be a real port,
    // so `evil.com:x.example.com` cannot pass as `evil.com`.
    if !port.is_empty()
        && !(port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u32>().is_ok_and(|n| n <= 65535))
    {
        return None;
    }
    let host = host.trim_end_matches('.');
    if host.is_empty() || host == "[]" {
        return None;
    }
    ascii_host(host)
}

/// Registrable domain. An IP literal or a single-label host has no eTLD+1 —
/// those compare literally instead of being widened.
pub fn etld_plus_one(host: &str) -> Option<String> {
    let h = ascii_host(host.trim().trim_end_matches('.'))?;
    if h.is_empty() {
        return None;
    }
    if h.starts_with('[') || h.chars().all(|c| c.is_ascii_digit() || c == '.') || !h.contains('.') {
        return Some(h);
    }
    match psl::domain_str(&h) {
        Some(d) => Some(d.to_ascii_lowercase()),
        None => Some(h),
    }
}

/// True when both inputs (URLs or bare hosts) resolve to the same eTLD+1.
pub fn same_site(a: &str, b: &str) -> bool {
    let (Some(ha), Some(hb)) = (host_of(a), host_of(b)) else {
        return false;
    };
    match (etld_plus_one(&ha), etld_plus_one(&hb)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// How the host of a stored URL relates to the host of a page on the same
/// site. `www.` is not a service of its own, so it is left out of the
/// comparison: `www.example.com` and `example.com` are twins, and each counts
/// as a parent of `shop.example.com`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostMatch {
    /// The very same host.
    Exact,
    /// The same host apart from a leading `www.`.
    Www,
    /// The page sits on a subdomain of the stored host.
    Parent,
    /// Another subdomain of the site.
    Other,
}

impl HostMatch {
    /// The stored login belongs to the page's own host.
    pub fn is_own(self) -> bool {
        matches!(self, HostMatch::Exact | HostMatch::Www)
    }
}

/// Relation of two hosts already known to be on the same site, both as
/// `host_of` returns them.
pub fn host_match(stored: &str, page: &str) -> HostMatch {
    if stored == page {
        return HostMatch::Exact;
    }
    let bare = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_string();
    let (stored, page) = (bare(stored), bare(page));
    if stored == page {
        HostMatch::Www
    } else if page.strip_suffix(stored.as_str()).is_some_and(|rest| rest.ends_with('.')) {
        HostMatch::Parent
    } else {
        HostMatch::Other
    }
}

/// Lowercased scheme of `url`, or `None` for a bare host (no `://`).
fn scheme_of(url: &str) -> Option<String> {
    url.trim()
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
}

/// True only for an explicit `https://` or `wss://` URL. A bare host is NOT
/// secure here: this answers "was this page served over TLS?", and a page URL
/// without a scheme proves nothing, so it fails closed.
pub fn is_secure_scheme(url: &str) -> bool {
    matches!(scheme_of(url).as_deref(), Some("https" | "wss"))
}

/// `localhost`, `*.localhost`, `127.0.0.0/8` and `[::1]`: traffic that never
/// leaves the machine, so plain http there exposes nothing to the network.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h == "[::1]" {
        return true;
    }
    let octets: Vec<&str> = h.split('.').collect();
    octets.len() == 4
        && octets[0] == "127"
        && octets
            .iter()
            .all(|o| !o.is_empty() && o.parse::<u8>().is_ok())
}

/// A private-network IP literal: IPv4 `10/8`, `172.16/12`, `192.168/16`,
/// link-local `169.254/16`, IPv6 unique-local `fc00::/7` and link-local
/// `fe80::/10`. Routers, NAS boxes and printers live there and almost never
/// serve TLS; only someone already on the local network could read their
/// plain-http traffic. Host names are not covered, only literal addresses.
pub fn is_private_lan_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    if let Ok(v4) = h.parse::<std::net::Ipv4Addr>() {
        return v4.is_private() || v4.is_link_local();
    }
    let inner = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    if let Ok(v6) = inner.parse::<std::net::Ipv6Addr>() {
        let first = v6.segments()[0];
        return (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80;
    }
    false
}

/// True when no stored scheme can be a downgrade for `page`: it is served
/// over TLS, or it is a loopback host.
pub fn page_accepts_any_scheme(page: &str) -> bool {
    is_secure_scheme(page) || host_of(page).is_some_and(|h| is_loopback_host(&h))
}

/// Scheme half of the fill rule: may a credential stored under `stored` be
/// offered on `page`? Upgrades (http stored, https page) are allowed;
/// downgrades (https stored, plain-http page) are not, since anyone on the
/// network path of the http page could read what gets filled. A stored value
/// without a scheme counts as https: a bare `bank.com` most likely means the
/// real, TLS-served site, and a downgrade must not slip through just because
/// the scheme was never typed. Loopback pages are exempt; on private-network
/// IP pages only a scheme-less stored value is let through.
pub fn scheme_allows(stored: &str, page: &str) -> bool {
    if page_accepts_any_scheme(page) {
        return true;
    }
    match scheme_of(stored).as_deref() {
        Some("http" | "ws") => true,
        // On a private-network IP page a login saved without a scheme (the
        // usual router entry) still fills; one saved explicitly as https
        // does not, since that device does speak TLS.
        None => host_of(page).is_some_and(|h| is_private_lan_host(&h)),
        _ => false,
    }
}

/// The full autofill gate: same site AND no https-to-http downgrade.
pub fn fill_allowed(stored: &str, page: &str) -> bool {
    same_site(stored, page) && scheme_allows(stored, page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_hosts_from_real_urls() {
        assert_eq!(
            host_of("https://login.example.com/path?q=1#f").unwrap(),
            "login.example.com"
        );
        assert_eq!(
            host_of("http://user:pw@Example.COM:8443/x").unwrap(),
            "example.com"
        );
        assert_eq!(
            host_of("example.com").unwrap(),
            "example.com",
            "a bare host is accepted"
        );
        assert_eq!(host_of("https://[::1]:8080/x").unwrap(), "[::1]");
        assert_eq!(
            host_of("https://example.com.").unwrap(),
            "example.com",
            "trailing root dot dropped"
        );
    }

    #[test]
    fn rejects_hostless_input() {
        for bad in [
            "",
            "   ",
            "https://",
            "file:///Users/x/secrets.txt",
            "about:blank",
            "not a url",
        ] {
            assert!(host_of(bad).is_none(), "{bad:?} must not yield a host");
        }
    }

    #[test]
    fn etld_plus_one_uses_the_public_suffix_list() {
        assert_eq!(
            etld_plus_one("login.example.co.uk").unwrap(),
            "example.co.uk"
        );
        assert_eq!(etld_plus_one("example.com").unwrap(), "example.com");
        assert_eq!(etld_plus_one("a.b.c.example.com").unwrap(), "example.com");
        assert_eq!(
            etld_plus_one("myapp.github.io").unwrap(),
            "myapp.github.io",
            "github.io is a public suffix"
        );
    }

    #[test]
    fn ip_and_single_label_hosts_compare_literally() {
        assert_eq!(etld_plus_one("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(etld_plus_one("[::1]").unwrap(), "[::1]");
        assert_eq!(etld_plus_one("localhost").unwrap(), "localhost");
    }

    #[test]
    fn treats_backslash_as_an_authority_separator() {
        assert_eq!(
            host_of("https://evil.com\\@example.com/").unwrap(),
            "evil.com",
            "backslash terminates the authority before the fake userinfo"
        );
        assert!(!same_site(
            "https://evil.com\\@example.com/",
            "https://example.com"
        ));
        assert!(same_site(
            "https://evil.com\\@example.com/",
            "https://evil.com"
        ));
        assert_eq!(
            host_of("https://example.com\\path").unwrap(),
            "example.com",
            "backslash before the path with no userinfo"
        );
    }

    #[test]
    fn rejects_an_unterminated_ipv6_bracket() {
        assert!(
            host_of("https://[::1/x").is_none(),
            "missing closing ']' must not fall through to a bogus host"
        );
        assert_eq!(
            host_of("https://[::1]:8080/x").unwrap(),
            "[::1]",
            "a properly terminated IPv6 literal still works"
        );
    }

    #[test]
    fn rejects_a_non_numeric_or_out_of_range_port() {
        for bad in [
            "https://example.com:bogus",
            "https://evil.com:x.example.com/",
            "https://example.com:65536",
            "https://example.com:99999999999999999999",
            "https://example.com:+80",
            "https://example.com:80:80",
            "https://[::1]:bogus/x",
            "https://[::1]x",
            "https://[::1]:65536",
        ] {
            assert!(host_of(bad).is_none(), "{bad:?} must not yield a host");
        }
        assert!(!same_site("https://evil.com:x.example.com/", "https://evil.com"));
    }

    #[test]
    fn accepts_empty_or_valid_ports() {
        assert_eq!(host_of("https://example.com:/x").unwrap(), "example.com");
        assert_eq!(host_of("https://example.com:0").unwrap(), "example.com");
        assert_eq!(host_of("https://example.com:65535").unwrap(), "example.com");
        assert_eq!(host_of("https://[::1]:").unwrap(), "[::1]");
        assert_eq!(host_of("https://[::1]").unwrap(), "[::1]");
    }

    #[test]
    fn same_site_is_etld_plus_one_equality() {
        assert!(same_site(
            "https://login.example.com/a",
            "https://example.com"
        ));
        assert!(same_site(
            "https://shop.example.co.uk",
            "https://www.example.co.uk/x"
        ));
        assert!(!same_site(
            "https://evil.com/example.com",
            "https://example.com"
        ));
        assert!(
            !same_site("https://a.github.io", "https://b.github.io"),
            "separate sites under a public suffix"
        );
        assert!(!same_site("https://example.com", "garbage"));
    }

    #[test]
    fn host_match_tells_own_parent_and_other_hosts_apart() {
        use HostMatch::*;
        for (stored, page, want) in [
            ("a.example.com", "a.example.com", Exact),
            ("example.com", "www.example.com", Www),
            ("www.example.com", "example.com", Www),
            ("example.com", "a.example.com", Parent),
            ("www.example.com", "a.example.com", Parent),
            ("b.example.com", "a.b.example.com", Parent),
            ("b.example.com", "a.example.com", Other),
            ("a.example.com", "example.com", Other),
            ("a.example.com", "www.example.com", Other),
            // A shared ending is not a parent without the dot.
            ("a.example.com", "ba.example.com", Other),
        ] {
            assert_eq!(host_match(stored, page), want, "{stored} on {page}");
        }
    }

    #[test]
    fn idn_hosts_take_their_punycode_form() {
        for s in [
            "https://bücher.de/x",
            "bücher.de",
            "https://BÜCHER.de",
            "https://Bücher.DE./",
            "https://bücher。de。/",
            "https://user:pw@bücher.de:8443/x",
            // Decomposed u + combining diaeresis.
            "https://bu\u{308}cher.de",
            "https://xn--bcher-kva.de/",
            "https://XN--BCHER-KVA.DE./",
        ] {
            assert_eq!(host_of(s).as_deref(), Some("xn--bcher-kva.de"), "{s}");
        }
        assert_eq!(etld_plus_one("shop.bücher.de").unwrap(), "xn--bcher-kva.de");
        assert_eq!(etld_plus_one("Shop.XN--Bcher-KVA.de").unwrap(), "xn--bcher-kva.de");
    }

    #[test]
    fn idn_same_site_is_exact_ascii_equality() {
        assert!(same_site("bücher.de", "https://shop.xn--bcher-kva.de/"));
        assert!(fill_allowed("https://bücher.de", "https://xn--bcher-kva.de/login"));
        assert!(!same_site("bücher.de", "https://bucher.de"));
        assert!(!same_site("https://xn--bcher-kva.de", "https://bücher.com"));
        // Cyrillic "а" in an otherwise Latin name.
        assert!(!same_site("https://p\u{430}ypal.com", "https://paypal.com"));
        assert!(
            !same_site("https://straße.de", "https://strasse.de"),
            "browsers keep ß apart from ss"
        );
    }

    #[test]
    fn idn_public_suffixes_still_separate_sites() {
        assert_eq!(etld_plus_one("a.пример.рф").unwrap(), "xn--e1afmkfd.xn--p1ai");
        assert!(same_site("https://a.пример.рф", "https://xn--e1afmkfd.xn--p1ai"));
        assert!(!same_site("https://один.公司.cn", "https://два.公司.cn"));
    }

    #[test]
    fn names_without_an_ascii_form_never_match() {
        for bad in [
            // A leading combining mark, a disallowed character, and labels
            // whose full-width characters would turn into URL delimiters.
            "https://\u{308}a.de",
            "https://ü\u{fffd}.de",
            "https://ü＠example.com",
            "https://ü：80.de",
            "https://example.com／ü",
            "https://。",
        ] {
            assert!(host_of(bad).is_none(), "{bad:?}");
            assert!(!same_site(bad, bad), "{bad:?}");
        }
        assert!(etld_plus_one("ü＠example.com").is_none());
        // An invalid punycode label is plain ASCII: it equals only itself.
        assert_eq!(host_of("https://xn--a.de").as_deref(), Some("xn--a.de"));
        assert!(!same_site("https://xn--a.de", "https://a.de"));
    }

    #[test]
    fn https_stored_is_not_offered_on_an_http_page() {
        assert!(!fill_allowed(
            "https://bank.com/login",
            "http://bank.com/login"
        ));
        assert!(!fill_allowed("https://bank.com", "http://www.bank.com/"));
        assert!(!fill_allowed("wss://bank.com", "http://bank.com"));
        assert!(fill_allowed("https://bank.com", "https://www.bank.com/"));
    }

    #[test]
    fn http_stored_is_offered_on_both_http_and_https_pages() {
        assert!(fill_allowed(
            "http://intranet.example.com",
            "https://intranet.example.com"
        ));
        assert!(fill_allowed(
            "http://intranet.example.com",
            "http://intranet.example.com/x"
        ));
        assert!(fill_allowed(
            "HTTP://Intranet.Example.com",
            "http://intranet.example.com"
        ));
    }

    #[test]
    fn a_schemeless_stored_value_counts_as_https() {
        assert!(fill_allowed("bank.com", "https://bank.com"));
        assert!(
            !fill_allowed("bank.com", "http://bank.com"),
            "a bare host must not open a downgrade path"
        );
    }

    #[test]
    fn loopback_pages_ignore_the_scheme_rule() {
        for page in [
            "http://localhost:3000/login",
            "http://app.localhost/",
            "http://127.0.0.1:8080/",
            "http://[::1]:8080/",
        ] {
            let host = host_of(page).unwrap();
            assert!(is_loopback_host(&host), "{page}");
            assert!(scheme_allows("https://whatever", page), "{page}");
        }
        assert!(fill_allowed(
            "https://localhost:3000",
            "http://localhost:3000/"
        ));
        assert!(fill_allowed("localhost", "http://localhost:3000/"));
        assert!(fill_allowed("https://127.0.0.1", "http://127.0.0.1:8080/"));
        assert!(!is_loopback_host("127.0.0.1.evil.com"));
        assert!(!is_loopback_host("localhost.evil.com"));
        assert!(!is_loopback_host("128.0.0.1"));
    }

    #[test]
    fn private_lan_ip_pages_accept_scheme_less_logins() {
        assert!(is_private_lan_host("192.168.50.163"));
        assert!(is_private_lan_host("10.0.0.1"));
        assert!(is_private_lan_host("172.16.0.1"));
        assert!(is_private_lan_host("172.31.255.254"));
        assert!(is_private_lan_host("169.254.1.1"));
        assert!(is_private_lan_host("[fd12:3456::1]"));
        assert!(is_private_lan_host("[fe80::1]"));
        assert!(!is_private_lan_host("172.32.0.1"));
        assert!(!is_private_lan_host("8.8.8.8"));
        assert!(!is_private_lan_host("192.168.1.1.evil.com"));
        assert!(!is_private_lan_host("router.local"));
        assert!(!is_private_lan_host("[2001:db8::1]"));
        // A bare or https-stored router login still fills on its plain-http page.
        assert!(fill_allowed("192.168.50.163", "http://192.168.50.163/login"));
        assert!(
            !fill_allowed("https://192.168.50.163", "http://192.168.50.163/"),
            "an explicitly https-stored device login is not downgraded"
        );
        assert!(fill_allowed("http://192.168.50.163", "http://192.168.50.163/"));
        assert!(fill_allowed("https://192.168.50.163", "https://192.168.50.163/"));
        // Public hosts keep the no-downgrade rule.
        assert!(!fill_allowed("https://bank.com", "http://bank.com/"));
    }

    #[test]
    fn is_secure_scheme_needs_an_explicit_tls_scheme() {
        assert!(is_secure_scheme("https://example.com"));
        assert!(is_secure_scheme("HTTPS://example.com"));
        assert!(is_secure_scheme("wss://example.com"));
        assert!(!is_secure_scheme("http://example.com"));
        assert!(
            !is_secure_scheme("example.com"),
            "a bare page url proves nothing"
        );
    }
}
