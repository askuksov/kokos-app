//! Finding a login that an import would add a second time.
//!
//! Two logins are compared by their duplicate key (site, username, password)
//! and then by their details (notes, TOTP, further fields): an imported login
//! is a duplicate only of one that already holds everything it has. The vault
//! and the file are both untrusted here (either may come from a crafted
//! import), so every product of fields and every list is capped.

use std::collections::{HashMap, HashSet};

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::Result;

/// Most entries with the same site, username and password one login is
/// compared with; beyond that it is imported.
const MAX_LOGIN_CANDIDATES: usize = 64;

/// Most site, username and password combinations read from one entry.
const MAX_ENTRY_KEYS: usize = 10_000;

/// Length-prefixed so the hashed parts stay apart whatever they contain.
pub(crate) fn feed(h: &mut Sha256, part: &str) {
    h.update((part.len() as u64).to_le_bytes());
    h.update(part.as_bytes());
}

/// The site part of a duplicate key: the registrable domain (eTLD+1) of the
/// URL's host -- browsers save one login per origin, so `www.example.com` and
/// `example.com` with the same credentials are one account -- or the trimmed
/// lowercased URL when it has no http(s) host (`android://...`).
fn site_of(url: &str) -> Zeroizing<String> {
    use crate::url_match::{etld_plus_one, host_of};
    Zeroizing::new(match host_of(url) {
        Some(h) => etld_plus_one(&h).unwrap_or(h),
        None => url.trim().to_lowercase(),
    })
}

/// Hashed so a set of keys never holds passwords in clear.
fn site_key(site: &str, username: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [site, username, password] {
        feed(&mut h, part);
    }
    h.finalize().into()
}

/// What stands in for the site of a login without a URL: its title, the only
/// thing that tells two devices with the same credentials apart. The line
/// break keeps it apart from a site, which is trimmed.
fn title_site(title: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("\n{}", title.trim().to_lowercase()))
}

/// The duplicate key of a login with a URL: SHA-256 of site, username and
/// password.
pub(crate) fn dup_key(url: &str, username: &str, password: &str) -> [u8; 32] {
    site_key(&site_of(url), username, password)
}

/// `dup_key`, with the title in place of the site when there is no URL.
pub(crate) fn titled_key(url: &str, title: &str, username: &str, password: &str) -> [u8; 32] {
    if url.trim().is_empty() {
        site_key(&title_site(title), username, password)
    } else {
        dup_key(url, username, password)
    }
}

pub(crate) type Detail = [u8; 32];

fn detail(kind: &str, name: &str, value: &str) -> Detail {
    let mut h = Sha256::new();
    feed(&mut h, kind);
    feed(&mut h, name);
    feed(&mut h, value);
    h.finalize().into()
}

/// The service a URL points at: userinfo, host without `www.`, port unless it
/// is the scheme's default, query and fragment (either may name a tenant).
/// Scheme and path are left out, they differ between exporters. A URL with no
/// http(s) host counts verbatim.
fn url_service(url: &str) -> Zeroizing<String> {
    let url = url.trim();
    let Some(host) = crate::url_match::host_of(url) else {
        return Zeroizing::new(url.to_string());
    };
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let (userinfo, host_port) = authority.rsplit_once('@').unwrap_or(("", authority));
    let port = match host_port.rsplit_once(']') {
        Some((_, after)) => after.strip_prefix(':').unwrap_or(""),
        None => host_port.split_once(':').map_or("", |(_, p)| p),
    };
    let secure = scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss");
    let plain = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws");
    let port = if (port == "443" && secure) || (port == "80" && plain) { "" } else { port };
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let extra = rest.find(['?', '#']).map_or("", |i| &rest[i..]);
    Zeroizing::new(format!("{userinfo}@{host}:{port}{extra}"))
}

/// What a field adds to a login besides its username and password, hashed.
pub(crate) fn field_detail(template_id: Option<&str>, field_type: &str, name: &str, value: &str) -> Option<Detail> {
    if value.is_empty() || matches!(template_id, Some("tpl_username" | "tpl_password")) {
        return None;
    }
    if template_id == Some("tpl_url") || field_type == "url" {
        return Some(detail("url", "", &url_service(value)));
    }
    if template_id == Some("tpl_totp") || field_type == "otp" {
        return Some(match crate::totp::parse(value) {
            Ok(p) => p.fingerprint(),
            Err(_) => detail("totp", "", value),
        });
    }
    Some(detail("field", name, value))
}

/// Verbatim: both importers store notes as they come, so indentation that is
/// not in the vault yet is something an import would add.
pub(crate) fn notes_detail(notes: &str) -> Option<Detail> {
    (!notes.trim().is_empty()).then(|| detail("notes", "", notes))
}

/// One known login exactly: a key with the full set of its details, in an
/// order-independent form.
fn exact(key: &[u8; 32], details: &HashSet<Detail>) -> [u8; 32] {
    let mut sorted: Vec<&Detail> = details.iter().collect();
    sorted.sort_unstable();
    let mut h = Sha256::new();
    h.update(key);
    for d in sorted {
        h.update(d);
    }
    h.finalize().into()
}

/// Logins to compare with: those in the vault, then those just imported.
pub(crate) struct KnownLogins {
    details: Vec<HashSet<Detail>>,
    by_key: HashMap<[u8; 32], Vec<usize>>,
    /// `exact` of every key of every login, beyond the candidate limit too: an
    /// unchanged re-import must find its logins however many share a key.
    exact: HashSet<[u8; 32]>,
}

/// The parts of a vault login its duplicate keys are made of.
#[derive(Default)]
struct LoginParts {
    title: Zeroizing<String>,
    /// Non-blank ones.
    urls: Vec<Zeroizing<String>>,
    /// Username fields proper, whatever else could pass for a login.
    usernames: Vec<Zeroizing<String>>,
    /// Emails and login-like fields: they only count without a username.
    fallback_names: Vec<Zeroizing<String>>,
    /// The first email: the login of an entry without a username. An
    /// untemplated login-like field is not, an importer keeps such a field as
    /// it found it next to an empty username.
    email: Zeroizing<String>,
    passwords: Vec<Zeroizing<String>>,
    password: Zeroizing<String>,
}

impl LoginParts {
    fn add(&mut self, template_id: Option<&str>, field_type: &str, name: &str, protected: bool, value: Zeroizing<String>) {
        if template_id == Some("tpl_username") && !value.trim().is_empty() {
            self.usernames.push(value.clone());
        }
        if template_id == Some("tpl_password") && self.password.is_empty() {
            self.password = value.clone();
        }
        if template_id == Some("tpl_url") || field_type == "url" {
            if !value.trim().is_empty() {
                self.urls.push(value);
            }
        } else if crate::health::is_password_field("login", field_type, template_id) {
            self.passwords.push(value);
        } else if !protected
            && (template_id == Some("tpl_email")
                || field_type == "email"
                || (template_id.is_none()
                    && field_type == "text"
                    && matches!(name.to_lowercase().as_str(), "username" | "login" | "user" | "user name")))
            && !value.trim().is_empty()
        {
            if self.email.is_empty() && (template_id == Some("tpl_email") || field_type == "email") {
                self.email = value.clone();
            }
            self.fallback_names.push(value);
        }
    }

    /// Every key this entry answers to: the one of its username and password
    /// proper on each site, then each site with each password field and each
    /// username (an entry from KeePass keeps its login in the email field, an
    /// AI import in an untemplated one). Without a URL the title is the site
    /// (`titled_key`); no password counts as the empty one, which is what a row
    /// without it produces. Too many combinations, and only the former remain.
    fn for_each_key(&self, mut f: impl FnMut([u8; 32])) {
        let none = [Zeroizing::new(String::new())];
        let names = match (self.usernames.is_empty(), self.fallback_names.is_empty()) {
            (false, _) => &self.usernames[..],
            (true, false) => &self.fallback_names,
            (true, true) => &none,
        };
        let words = if self.passwords.is_empty() { &none[..] } else { &self.passwords };

        let mut sites: Vec<Zeroizing<String>> = self.urls.iter().map(|u| site_of(u)).collect();
        if sites.is_empty() {
            sites.push(title_site(&self.title));
        }
        sites.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        sites.dedup_by(|a, b| a.as_str() == b.as_str());

        // The login it is known by: its username, else its email.
        let username = self.usernames.first().map_or(self.email.as_str(), |u| u.as_str());
        for s in &sites {
            f(site_key(s, username, &self.password));
        }
        if sites.len().saturating_mul(names.len()).saturating_mul(words.len()) > MAX_ENTRY_KEYS {
            return;
        }
        for s in &sites {
            for n in names {
                for p in words {
                    f(site_key(s, n, p));
                }
            }
        }
    }
}

impl KnownLogins {
    /// Reads the live logins; only keys in `wanted` (the export's own) are kept.
    pub(crate) fn load(conn: &Connection, wanted: &HashSet<[u8; 32]>) -> Result<Self> {
        let mut known = KnownLogins { details: Vec::new(), by_key: HashMap::new(), exact: HashSet::new() };
        let mut stmt = conn.prepare(
            "SELECT e.id, e.notes, f.template_id, f.field_type, f.name, f.value, f.is_protected, e.title
             FROM entries e LEFT JOIN entry_fields f ON f.entry_id = e.id
             WHERE e.is_deleted = 0 AND e.entry_type = 'login'
             ORDER BY e.id",
        )?;
        let mut rows = stmt.query([])?;
        let mut current: Option<String> = None;
        let mut parts = LoginParts::default();
        let mut details = HashSet::new();
        let mut url_details = HashSet::new();
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            if current.as_deref() != Some(id.as_str()) {
                if current.is_some() {
                    known.add_parts(
                        std::mem::take(&mut parts),
                        std::mem::take(&mut details),
                        &std::mem::take(&mut url_details),
                        wanted,
                    );
                }
                let notes = Zeroizing::new(r.get::<_, Option<String>>(1)?.unwrap_or_default());
                details.extend(notes_detail(&notes));
                parts.title = Zeroizing::new(r.get(7)?);
                current = Some(id);
            }
            let Some(name) = r.get::<_, Option<String>>(4)?.map(Zeroizing::new) else { continue };
            let template_id: Option<String> = r.get(2)?;
            let field_type = r.get::<_, Option<String>>(3)?.unwrap_or_default();
            let value = Zeroizing::new(r.get::<_, Option<String>>(5)?.unwrap_or_default());
            let protected = r.get::<_, Option<i64>>(6)?.unwrap_or(0) != 0;
            let d = field_detail(template_id.as_deref(), &field_type, &name, &value);
            if template_id.as_deref() == Some("tpl_url") || field_type == "url" {
                url_details.extend(d);
            }
            details.extend(d);
            parts.add(template_id.as_deref(), &field_type, &name, protected, value);
        }
        if current.is_some() {
            known.add_parts(parts, details, &url_details, wanted);
        }
        Ok(known)
    }

    /// `url_details` are the part of `details` a browser row cannot carry (its
    /// URL is in the key): an unchanged browser re-import must find the entry
    /// exactly without them too.
    fn add_parts(
        &mut self,
        parts: LoginParts,
        details: HashSet<Detail>,
        url_details: &HashSet<Detail>,
        wanted: &HashSet<[u8; 32]>,
    ) {
        let mut keys: HashSet<[u8; 32]> = HashSet::new();
        parts.for_each_key(|k| {
            if wanted.contains(&k) {
                keys.insert(k);
            }
        });
        if !keys.is_empty() {
            if !url_details.is_empty() {
                let without_urls: HashSet<Detail> = details.difference(url_details).copied().collect();
                for k in &keys {
                    self.exact.insert(exact(k, &without_urls));
                }
            }
            self.add(keys, details);
        }
    }

    /// Whether a known login with one of `keys` already holds all of `details`.
    /// Each candidate is compared once, at most `MAX_LOGIN_CANDIDATES` in all.
    pub(crate) fn covers(&self, keys: &[[u8; 32]], details: &HashSet<Detail>) -> bool {
        if keys.iter().any(|k| self.exact.contains(&exact(k, details))) {
            return true;
        }
        let mut checked = HashSet::new();
        for &i in keys.iter().filter_map(|k| self.by_key.get(k)).flatten() {
            if !checked.insert(i) {
                continue;
            }
            if details.is_subset(&self.details[i]) {
                return true;
            }
            if checked.len() >= MAX_LOGIN_CANDIDATES {
                return false;
            }
        }
        false
    }

    /// `keys` are distinct. A login over the limit for all of its keys is not
    /// kept: `covers` would never reach it.
    pub(crate) fn add(&mut self, keys: impl IntoIterator<Item = [u8; 32]>, details: HashSet<Detail>) {
        let i = self.details.len();
        let mut kept = false;
        for k in keys {
            self.exact.insert(exact(&k, &details));
            let list = self.by_key.entry(k).or_default();
            if list.len() < MAX_LOGIN_CANDIDATES {
                list.push(i);
                kept = true;
            }
        }
        if kept {
            self.details.push(details);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(v: &str) -> Zeroizing<String> {
        Zeroizing::new(v.to_string())
    }

    fn keys(parts: &LoginParts) -> HashSet<[u8; 32]> {
        let mut out = HashSet::new();
        parts.for_each_key(|k| {
            out.insert(k);
        });
        out
    }

    fn key(n: u32) -> [u8; 32] {
        detail("k", "", &n.to_string())
    }

    #[test]
    fn a_username_beats_login_like_fields() {
        let mut p = LoginParts::default();
        p.add(Some("tpl_email"), "email", "Email", false, value("me@a.com"));
        p.add(Some("tpl_url"), "url", "URL", false, value("https://a.com"));
        p.add(Some("tpl_password"), "secret", "Password", true, value("pw"));
        assert!(keys(&p).contains(&dup_key("https://www.a.com/x", "me@a.com", "pw")), "no username: the email counts");
        p.add(Some("tpl_username"), "text", "Username", false, value("me"));
        let k = keys(&p);
        assert!(k.contains(&dup_key("https://a.com", "me", "pw")));
        assert!(!k.contains(&dup_key("https://a.com", "me@a.com", "pw")));
    }

    #[test]
    fn an_email_login_is_not_known_by_an_empty_username() {
        let mut p = LoginParts::default();
        p.add(Some("tpl_url"), "url", "URL", false, value("https://a.com"));
        p.add(Some("tpl_email"), "email", "Email", false, value("alice@example.com"));
        p.add(Some("tpl_password"), "secret", "Password", true, value("pw"));
        let k = keys(&p);
        assert!(k.contains(&dup_key("https://a.com", "alice@example.com", "pw")));
        assert!(!k.contains(&dup_key("https://a.com", "", "pw")), "a password-only row is another login");
        let mut bare = LoginParts::default();
        bare.add(Some("tpl_url"), "url", "URL", false, value("https://a.com"));
        bare.add(Some("tpl_password"), "secret", "Password", true, value("pw"));
        assert!(keys(&bare).contains(&dup_key("https://a.com", "", "pw")), "without any login it is the empty one");
    }

    #[test]
    fn a_login_like_field_does_not_replace_an_empty_username() {
        let mut p = LoginParts::default();
        p.add(Some("tpl_url"), "url", "URL", false, value("https://a.com"));
        p.add(None, "text", "Login", false, value("other"));
        p.add(Some("tpl_password"), "secret", "Password", true, value("pw"));
        assert!(keys(&p).contains(&dup_key("https://a.com", "", "pw")), "as an importer stored it");
    }

    #[test]
    fn a_blank_username_lets_the_email_count() {
        let mut p = LoginParts::default();
        p.add(Some("tpl_url"), "url", "URL", false, value("https://a.com"));
        p.add(Some("tpl_username"), "text", "Username", false, value("\u{a0} "));
        p.add(Some("tpl_email"), "email", "Email", false, value(" alice@example.com"));
        p.add(Some("tpl_password"), "secret", "Password", true, value("pw"));
        let k = keys(&p);
        assert!(k.contains(&dup_key("https://a.com", " alice@example.com", "pw")), "kept verbatim");
        assert!(!k.contains(&dup_key("https://a.com", "\u{a0} ", "pw")));
    }

    #[test]
    fn notes_differing_only_in_indentation_are_different() {
        assert_ne!(notes_detail("command\nnext"), notes_detail("    command\nnext"));
        assert_eq!(notes_detail(" \n "), None);
    }

    #[test]
    fn an_unchanged_login_is_found_beyond_the_candidate_limit() {
        let mut known = known();
        for i in 0..=MAX_LOGIN_CANDIDATES {
            known.add([key(0)], one(i));
        }
        assert!(known.covers(&[key(0)], &one(MAX_LOGIN_CANDIDATES)), "the 65th is found exactly");
        assert!(!known.covers(&[key(0)], &one(MAX_LOGIN_CANDIDATES + 1)));
    }

    #[test]
    fn keys_per_entry_are_capped() {
        let mut p = LoginParts::default();
        p.add(Some("tpl_username"), "text", "Username", false, value("me"));
        p.add(Some("tpl_password"), "secret", "Password", true, value("pw"));
        for i in 0..400 {
            p.add(None, "url", "URL", false, value(&format!("https://h{i}.com")));
            p.add(None, "secret", "S", true, value(&format!("s{i}")));
        }
        let mut n = 0;
        p.for_each_key(|_| n += 1);
        assert_eq!(n, 400, "one key per site is all that is left");
        assert!(keys(&p).contains(&dup_key("https://h7.com", "me", "pw")));
    }

    fn known() -> KnownLogins {
        KnownLogins { details: Vec::new(), by_key: HashMap::new(), exact: HashSet::new() }
    }

    fn one(n: usize) -> HashSet<Detail> {
        HashSet::from([detail("d", "", &n.to_string())])
    }

    /// `one(n)` and something else besides.
    fn more(n: usize) -> HashSet<Detail> {
        HashSet::from([detail("d", "", &n.to_string()), detail("extra", "", "")])
    }

    #[test]
    fn lists_and_details_stop_growing_at_the_limit() {
        let mut known = known();
        let all: Vec<[u8; 32]> = (0..10).map(key).collect();
        for i in 0..MAX_LOGIN_CANDIDATES * 3 {
            known.add(all.clone(), one(i));
        }
        assert!(known.by_key.values().all(|l| l.len() == MAX_LOGIN_CANDIDATES));
        assert_eq!(known.details.len(), MAX_LOGIN_CANDIDATES);
    }

    /// The same candidates under both keys use up the limit once, so the one
    /// that only the second key leads to is still reached.
    #[test]
    fn a_candidate_under_several_keys_counts_once() {
        let mut known = known();
        let shared = MAX_LOGIN_CANDIDATES - 10;
        for i in 0..shared {
            known.add([key(0), key(1)], one(i));
        }
        // More than the query asks for, so only the subset comparison finds it.
        known.add([key(1)], more(shared));
        assert!(known.covers(&[key(0), key(1)], &one(shared)));
        assert!(!known.covers(&[key(0)], &one(shared)));
    }

    #[test]
    fn candidates_are_capped_over_all_keys() {
        let mut known = known();
        for i in 0..MAX_LOGIN_CANDIDATES {
            known.add([key(0)], one(i));
        }
        known.add([key(1)], more(MAX_LOGIN_CANDIDATES));
        let target = one(MAX_LOGIN_CANDIDATES);
        assert!(known.covers(&[key(1)], &target));
        assert!(!known.covers(&[key(0), key(1)], &target), "the first key used up the limit");
    }
}
