//! CSPRNG password generator. Port of the Go reference crypto/password.go:
//! required min-per-class chars first, fill from the union charset, then
//! Fisher-Yates shuffle — all draws from the OS CSPRNG (rand::rngs::OsRng).
//!
//! Also generates passphrases: words drawn uniformly from the EFF Long
//! Wordlist (7776 words, embedded in the binary) with the same CSPRNG.

use rand::rngs::OsRng;
use rand::RngCore;

use crate::error::{Result, VaultError};

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()_+-=[]{}|;:,.<>?";
/// Characters that are easy to confuse with one another when read or typed
/// by hand (`0`/`O`/`o`, `1`/`l`/`I`/`|`).
pub const SIMILAR: &str = "0Oo1lI|";
/// Upper bound on the user's own exclusion set (it is a set, so anything
/// longer is necessarily repetitive or outside the charset).
pub const MAX_EXCLUDE_LEN: usize = 256;

#[derive(Debug, Clone)]
pub struct GenOpts {
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub min_upper: usize,
    pub min_lower: usize,
    pub min_digits: usize,
    pub min_symbols: usize,
    /// Drop look-alike characters (`SIMILAR`) from every class.
    pub exclude_similar: bool,
    /// The user's own characters to leave out; characters outside the
    /// charset are ignored.
    pub exclude: String,
}

/// Uniform index in [0, n) from the CSPRNG via rejection sampling (avoids the
/// modulo bias a plain `next_u32() % n` would introduce).
fn secure_index(n: usize) -> usize {
    debug_assert!(n > 0);
    let bound = (u32::MAX as usize / n) * n;
    loop {
        let r = OsRng.next_u32() as usize;
        if r < bound {
            return r % n;
        }
    }
}

pub fn generate(opts: &GenOpts) -> Result<String> {
    const MAX_LENGTH: usize = 512;
    if opts.length < 4 || opts.length > MAX_LENGTH {
        return Err(VaultError::GeneratorOptions("length must be between 4 and 512".into()));
    }
    for (name, class, enabled, min) in [
        ("min_lower", "lower", opts.lower, opts.min_lower),
        ("min_upper", "upper", opts.upper, opts.min_upper),
        ("min_digits", "digits", opts.digits, opts.min_digits),
        ("min_symbols", "symbols", opts.symbols, opts.min_symbols),
    ] {
        if !enabled && min > 0 {
            return Err(VaultError::GeneratorOptions(format!("{name} must be 0 when {class} is disabled")));
        }
    }
    let mins_sum = opts.min_lower
        .saturating_add(opts.min_upper)
        .saturating_add(opts.min_digits)
        .saturating_add(opts.min_symbols);
    if mins_sum > opts.length {
        return Err(VaultError::GeneratorOptions("minimums exceed length".into()));
    }
    if opts.exclude.chars().count() > MAX_EXCLUDE_LEN {
        return Err(VaultError::GeneratorOptions(format!(
            "the excluded set may hold at most {MAX_EXCLUDE_LEN} characters"
        )));
    }
    let (charset, classes) = effective_classes(opts)?;
    let mut required: Vec<u8> = Vec::with_capacity(mins_sum);
    for (set, min) in &classes {
        for _ in 0..*min {
            required.push(set[secure_index(set.len())]);
        }
    }

    let mut out: Vec<u8> = Vec::with_capacity(opts.length);
    out.extend_from_slice(&required);
    while out.len() < opts.length {
        out.push(charset[secure_index(charset.len())]);
    }
    for i in (1..out.len()).rev() {
        let j = secure_index(i + 1);
        out.swap(i, j);
    }
    Ok(String::from_utf8(out).expect("ASCII charset yields valid UTF-8"))
}

/// The union charset and, per enabled class, its remaining characters with
/// that class's minimum — after the exclusions. A class with a positive
/// minimum but nothing left is an error (the minimum could never be met); a
/// class with minimum 0 and nothing left simply drops out.
fn effective_classes(opts: &GenOpts) -> Result<(Vec<u8>, Vec<(Vec<u8>, usize)>)> {
    let excluded = |b: u8| {
        let c = b as char;
        (opts.exclude_similar && SIMILAR.contains(c)) || opts.exclude.contains(c)
    };
    let mut charset: Vec<u8> = Vec::new();
    let mut classes: Vec<(Vec<u8>, usize)> = Vec::new();
    for (class, enabled, set, min) in [
        ("lowercase", opts.lower, LOWER, opts.min_lower),
        ("uppercase", opts.upper, UPPER, opts.min_upper),
        ("digit", opts.digits, DIGITS, opts.min_digits),
        ("symbol", opts.symbols, SYMBOLS, opts.min_symbols),
    ] {
        if !enabled {
            continue;
        }
        let left: Vec<u8> = set.iter().copied().filter(|&b| !excluded(b)).collect();
        if left.is_empty() {
            if min > 0 {
                return Err(VaultError::GeneratorOptions(format!(
                    "no {class} characters are left after the exclusions"
                )));
            }
            continue;
        }
        charset.extend_from_slice(&left);
        classes.push((left, min));
    }
    if charset.is_empty() {
        let msg = if opts.lower || opts.upper || opts.digits || opts.symbols {
            "every character is excluded"
        } else {
            "at least one character class must be enabled"
        };
        return Err(VaultError::GeneratorOptions(msg.into()));
    }
    Ok((charset, classes))
}

/// Strength of a password from `opts`, following how `generate` draws it:
/// each required character from its own class, the rest from the union of
/// what the exclusions left. Large minimums over a small class therefore
/// count for little (eight required digits from one remaining digit are 0
/// bits). The shuffle's choice of positions is not counted, so this errs low.
pub fn password_entropy_bits(opts: &GenOpts) -> Result<f64> {
    let (charset, classes) = effective_classes(opts)?;
    let required: usize = classes.iter().map(|(_, min)| min).sum();
    let required_bits: f64 = classes.iter().map(|(set, min)| *min as f64 * (set.len() as f64).log2()).sum();
    let free = opts.length.saturating_sub(required);
    Ok(required_bits + free as f64 * (charset.len() as f64).log2())
}

/// The EFF Long Wordlist, unmodified: `<five dice digits>\t<word>` per line.
const EFF_LARGE_WORDLIST: &str = include_str!("wordlists/eff_large_wordlist.txt");

pub const MIN_WORDS: usize = 3;
pub const MAX_WORDS: usize = 20;
/// Separator length cap, in characters.
pub const MAX_SEPARATOR_LEN: usize = 8;

#[derive(Debug, Clone)]
pub struct PassphraseOpts {
    pub words: usize,
    /// Placed between words; may be empty.
    pub separator: String,
    /// Upper-case the first letter of every word (adds no entropy).
    pub capitalize: bool,
    /// Append one random digit to one random word.
    pub include_digit: bool,
}

fn wordlist() -> &'static [&'static str] {
    static WORDS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    WORDS.get_or_init(|| {
        EFF_LARGE_WORDLIST
            .lines()
            .filter_map(|line| line.split_once('\t').map(|(_, w)| w.trim()))
            .filter(|w| !w.is_empty())
            .collect()
    })
}

fn check_passphrase_opts(opts: &PassphraseOpts) -> Result<()> {
    if !(MIN_WORDS..=MAX_WORDS).contains(&opts.words) {
        return Err(VaultError::GeneratorOptions(format!(
            "words must be between {MIN_WORDS} and {MAX_WORDS}"
        )));
    }
    if opts.separator.chars().count() > MAX_SEPARATOR_LEN {
        return Err(VaultError::GeneratorOptions(format!(
            "the separator may hold at most {MAX_SEPARATOR_LEN} characters"
        )));
    }
    if opts.separator.chars().any(char::is_control) {
        return Err(VaultError::GeneratorOptions("the separator must not contain control characters".into()));
    }
    Ok(())
}

pub fn generate_passphrase(opts: &PassphraseOpts) -> Result<String> {
    check_passphrase_opts(opts)?;
    let list = wordlist();
    let mut words: Vec<String> = (0..opts.words)
        .map(|_| {
            let w = list[secure_index(list.len())];
            if opts.capitalize {
                let mut chars = w.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().chain(chars).collect(),
                    None => String::new(),
                }
            } else {
                w.to_string()
            }
        })
        .collect();
    if opts.include_digit {
        let at = secure_index(words.len());
        let digit = DIGITS[secure_index(DIGITS.len())] as char;
        words[at].push(digit);
    }
    Ok(words.join(&opts.separator))
}

/// Strength of a passphrase from `opts`: `words * log2(list size)`, plus
/// `log2(10)` for the digit and `log2(words)` for which word carries it.
/// Capitalisation and the separator are fixed choices, so they add nothing.
pub fn passphrase_entropy_bits(opts: &PassphraseOpts) -> Result<f64> {
    check_passphrase_opts(opts)?;
    let mut bits = opts.words as f64 * (wordlist().len() as f64).log2();
    if opts.include_digit {
        bits += 10f64.log2() + (opts.words as f64).log2();
    }
    Ok(bits)
}

/// One generator request: a character password or a passphrase.
#[derive(Debug, Clone)]
pub enum GenRequest {
    Password(GenOpts),
    Passphrase(PassphraseOpts),
}

/// Generates a secret for `req` and returns it with its entropy estimate.
pub fn generate_with_entropy(req: &GenRequest) -> Result<(String, f64)> {
    match req {
        GenRequest::Password(o) => Ok((generate(o)?, password_entropy_bits(o)?)),
        GenRequest::Passphrase(o) => Ok((generate_passphrase(o)?, passphrase_entropy_bits(o)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> GenOpts {
        GenOpts {
            length: 16,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            min_upper: 1,
            min_lower: 1,
            min_digits: 1,
            min_symbols: 1,
            exclude_similar: false,
            exclude: String::new(),
        }
    }

    #[test]
    fn length_is_exact() {
        assert_eq!(generate(&base()).unwrap().chars().count(), 16);
    }

    #[test]
    fn honors_minimums_per_class() {
        for _ in 0..50 {
            let pw = generate(&base()).unwrap();
            assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
            assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
            assert!(pw.chars().any(|c| c.is_ascii_digit()));
            assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn only_selected_classes_appear() {
        let opts = GenOpts {
            upper: false,
            digits: false,
            symbols: false,
            min_upper: 0,
            min_digits: 0,
            min_symbols: 0,
            ..base()
        };
        let pw = generate(&opts).unwrap();
        assert!(pw.chars().all(|c| c.is_ascii_lowercase()));
    }

    #[test]
    fn rejects_no_class() {
        let opts = GenOpts {
            upper: false,
            lower: false,
            digits: false,
            symbols: false,
            min_upper: 0,
            min_lower: 0,
            min_digits: 0,
            min_symbols: 0,
            ..base()
        };
        assert!(matches!(generate(&opts), Err(crate::error::VaultError::GeneratorOptions(_))));
    }

    #[test]
    fn rejects_too_short() {
        assert!(matches!(
            generate(&GenOpts {
                length: 3,
                ..base()
            }),
            Err(crate::error::VaultError::GeneratorOptions(_))
        ));
    }

    #[test]
    fn happy_path_read_back() {
        let pw = generate(&base()).unwrap();
        assert_eq!(pw.chars().count(), 16);
        let valid_chars = [LOWER, UPPER, DIGITS, SYMBOLS]
            .iter()
            .flat_map(|&set| set.iter().copied())
            .collect::<Vec<u8>>();
        for c in pw.chars() {
            let b = c as u8;
            assert!(valid_chars.contains(&b), "stray byte {} in password", b);
        }
    }

    #[test]
    fn rejects_too_short_even_with_no_minimums() {
        let opts = GenOpts { length: 3, upper: true, lower: false, digits: false, symbols: false, min_upper: 0, min_lower: 0, min_digits: 0, min_symbols: 0, exclude_similar: false, exclude: String::new() };
        assert!(matches!(generate(&opts), Err(crate::error::VaultError::GeneratorOptions(_))));
    }

    #[test]
    fn rejects_minimums_exceeding_length() {
        let opts = GenOpts { length: 4, upper: true, lower: false, digits: false, symbols: false, min_upper: 5, min_lower: 0, min_digits: 0, min_symbols: 0, exclude_similar: false, exclude: String::new() };
        assert!(matches!(generate(&opts), Err(crate::error::VaultError::GeneratorOptions(_))));
    }

    #[test]
    fn rejects_huge_minimum_immediately_before_the_loop() {
        let opts = GenOpts { min_upper: 100_000_000, ..base() };
        let t0 = std::time::Instant::now();
        let r = generate(&opts);
        let elapsed = t0.elapsed();
        assert!(matches!(r, Err(crate::error::VaultError::GeneratorOptions(_))), "must reject");
        // Generous ceiling for busy CI; the unbounded loop takes seconds.
        assert!(elapsed < std::time::Duration::from_secs(1),
            "huge min_* must be rejected before the loop (took {elapsed:?})");
    }

    #[test]
    fn rejects_positive_minimum_for_disabled_class() {
        let opts = GenOpts { upper: false, min_upper: 1, ..base() };
        match generate(&opts) {
            Err(crate::error::VaultError::GeneratorOptions(msg)) => {
                assert!(msg.contains("min_upper") && msg.contains("upper is disabled"), "msg = {msg}");
            }
            other => panic!("expected GeneratorOptions error, got {other:?}"),
        }
        assert!(generate(&GenOpts { upper: false, min_upper: 0, ..base() }).is_ok(),
            "a disabled class with min 0 is fine");
    }

    #[test]
    fn rejects_length_above_max_accepts_max() {
        assert!(matches!(generate(&GenOpts { length: 513, ..base() }),
            Err(crate::error::VaultError::GeneratorOptions(_))), "length > 512 must be rejected");
        assert!(generate(&GenOpts { length: 512, ..base() }).is_ok(), "length == 512 must be accepted");
    }

    #[test]
    fn exclude_similar_removes_look_alikes() {
        let opts = GenOpts { length: 512, exclude_similar: true, ..base() };
        for _ in 0..20 {
            let pw = generate(&opts).unwrap();
            assert!(!pw.chars().any(|c| SIMILAR.contains(c)), "look-alike in {pw}");
        }
    }

    #[test]
    fn custom_exclusions_are_never_drawn() {
        let opts = GenOpts { length: 512, exclude: "aeiouAEIOU#$%".into(), ..base() };
        for _ in 0..20 {
            let pw = generate(&opts).unwrap();
            assert!(!pw.chars().any(|c| "aeiouAEIOU#$%".contains(c)), "excluded char in {pw}");
        }
    }

    #[test]
    fn exclusions_outside_the_charset_are_ignored() {
        let opts = GenOpts { exclude: "ёЖ€ \t".into(), ..base() };
        assert_eq!(generate(&opts).unwrap().chars().count(), 16);
    }

    #[test]
    fn excluding_a_whole_class_with_a_minimum_is_a_clear_error() {
        let opts = GenOpts { exclude: "0123456789".into(), ..base() };
        let t0 = std::time::Instant::now();
        match generate(&opts) {
            Err(VaultError::GeneratorOptions(msg)) => assert!(msg.contains("digit"), "msg = {msg}"),
            other => panic!("expected GeneratorOptions error, got {other:?}"),
        }
        assert!(t0.elapsed() < std::time::Duration::from_secs(1), "must fail fast, not spin");
    }

    #[test]
    fn excluding_a_whole_class_with_minimum_zero_drops_the_class() {
        let opts = GenOpts { exclude: "0123456789".into(), min_digits: 0, ..base() };
        for _ in 0..20 {
            let pw = generate(&opts).unwrap();
            assert!(!pw.chars().any(|c| c.is_ascii_digit()), "digit in {pw}");
        }
    }

    #[test]
    fn excluding_everything_is_a_clear_error() {
        let all: String = [LOWER, UPPER, DIGITS, SYMBOLS].concat().iter().map(|&b| b as char).collect();
        let opts = GenOpts {
            exclude: all,
            min_upper: 0, min_lower: 0, min_digits: 0, min_symbols: 0,
            ..base()
        };
        match generate(&opts) {
            Err(VaultError::GeneratorOptions(msg)) => assert!(msg.contains("every character"), "msg = {msg}"),
            other => panic!("expected GeneratorOptions error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_an_oversized_exclusion_set() {
        let opts = GenOpts { exclude: "x".repeat(MAX_EXCLUDE_LEN + 1), ..base() };
        assert!(matches!(generate(&opts), Err(VaultError::GeneratorOptions(_))));
    }

    #[test]
    fn minimums_still_hold_with_exclusions() {
        let opts = GenOpts {
            length: 8, exclude_similar: true, exclude: "ABCDEFGH".into(),
            min_upper: 2, min_lower: 2, min_digits: 2, min_symbols: 2,
            ..base()
        };
        for _ in 0..50 {
            let pw = generate(&opts).unwrap();
            assert!(pw.chars().filter(|c| c.is_ascii_uppercase()).count() >= 2, "{pw}");
            assert!(pw.chars().filter(|c| c.is_ascii_lowercase()).count() >= 2, "{pw}");
            assert!(pw.chars().filter(|c| c.is_ascii_digit()).count() >= 2, "{pw}");
            assert!(pw.chars().filter(|c| !c.is_ascii_alphanumeric()).count() >= 2, "{pw}");
            assert!(!pw.chars().any(|c| SIMILAR.contains(c) || "ABCDEFGH".contains(c)), "{pw}");
        }
    }

    #[test]
    fn password_entropy_counts_the_charset_left_after_exclusions() {
        // 26 + 26 + 10 + 26 = 88 characters; one required character from
        // each class, twelve from all 88.
        let full = password_entropy_bits(&base()).unwrap();
        let expected = 26f64.log2() * 3.0 + 10f64.log2() + 12.0 * 88f64.log2();
        assert!((full - expected).abs() < 1e-9, "full = {full}");
        let digits_only = GenOpts {
            upper: false, lower: false, symbols: false,
            min_upper: 0, min_lower: 0, min_symbols: 0,
            exclude: "01".into(),
            ..base()
        };
        let bits = password_entropy_bits(&digits_only).unwrap();
        assert!((bits - 16.0 * 3.0).abs() < 1e-9, "8 digits left → 3 bits each, got {bits}");
    }

    fn phrase() -> PassphraseOpts {
        PassphraseOpts { words: 5, separator: "-".into(), capitalize: false, include_digit: false }
    }

    #[test]
    fn wordlist_is_the_full_eff_list_without_duplicates() {
        let list = wordlist();
        assert_eq!(list.len(), 7776);
        let unique: std::collections::HashSet<_> = list.iter().collect();
        assert_eq!(unique.len(), 7776, "duplicate words would overstate the entropy");
        assert_eq!(list.first(), Some(&"abacus"));
        assert_eq!(list.last(), Some(&"zoom"));
        assert!(list.iter().all(|w| w.chars().all(|c| c.is_ascii_lowercase() || c == '-')));
    }

    #[test]
    fn passphrase_has_the_requested_words_from_the_list() {
        let list = wordlist();
        for _ in 0..20 {
            let p = generate_passphrase(&PassphraseOpts { separator: " ".into(), ..phrase() }).unwrap();
            let words: Vec<&str> = p.split(' ').collect();
            assert_eq!(words.len(), 5, "{p}");
            assert!(words.iter().all(|w| list.contains(w)), "{p}");
        }
    }

    #[test]
    fn passphrase_capitalises_every_word() {
        let p = generate_passphrase(&PassphraseOpts { separator: " ".into(), capitalize: true, ..phrase() }).unwrap();
        for w in p.split(' ') {
            assert!(w.chars().next().unwrap().is_ascii_uppercase(), "{p}");
        }
    }

    #[test]
    fn passphrase_digit_lands_on_exactly_one_word() {
        for _ in 0..20 {
            let p = generate_passphrase(&PassphraseOpts { separator: " ".into(), include_digit: true, ..phrase() }).unwrap();
            assert_eq!(p.chars().filter(|c| c.is_ascii_digit()).count(), 1, "{p}");
            let with_digit = p.split(' ').filter(|w| w.ends_with(|c: char| c.is_ascii_digit())).count();
            assert_eq!(with_digit, 1, "{p}");
        }
    }

    #[test]
    fn passphrase_rejects_out_of_range_options() {
        for opts in [
            PassphraseOpts { words: MIN_WORDS - 1, ..phrase() },
            PassphraseOpts { words: MAX_WORDS + 1, ..phrase() },
            PassphraseOpts { separator: "x".repeat(MAX_SEPARATOR_LEN + 1), ..phrase() },
            PassphraseOpts { separator: "\n".into(), ..phrase() },
        ] {
            assert!(matches!(generate_passphrase(&opts), Err(VaultError::GeneratorOptions(_))), "{opts:?}");
            assert!(matches!(passphrase_entropy_bits(&opts), Err(VaultError::GeneratorOptions(_))), "{opts:?}");
        }
        assert!(generate_passphrase(&PassphraseOpts { separator: String::new(), ..phrase() }).is_ok());
    }

    #[test]
    fn passphrase_entropy_follows_the_word_count() {
        let per_word = 7776f64.log2();
        let bits = passphrase_entropy_bits(&phrase()).unwrap();
        assert!((bits - 5.0 * per_word).abs() < 1e-9, "{bits}");
        let with_digit = passphrase_entropy_bits(&PassphraseOpts { include_digit: true, ..phrase() }).unwrap();
        assert!((with_digit - (5.0 * per_word + 10f64.log2() + 5f64.log2())).abs() < 1e-9, "{with_digit}");
    }

    #[test]
    fn generate_with_entropy_dispatches_on_the_mode() {
        let (pw, bits) = generate_with_entropy(&GenRequest::Password(base())).unwrap();
        assert_eq!(pw.chars().count(), 16);
        assert_eq!(bits, password_entropy_bits(&base()).unwrap());
        let spaced = PassphraseOpts { separator: " ".into(), ..phrase() };
        let (p, bits) = generate_with_entropy(&GenRequest::Passphrase(spaced.clone())).unwrap();
        assert_eq!(p.split(' ').count(), 5, "{p}");
        assert_eq!(bits, passphrase_entropy_bits(&spaced).unwrap());
    }

    #[test]
    fn password_entropy_follows_large_minimums() {
        // Eight required digits out of eight characters: 8 * log2(10), not
        // 8 * log2(88).
        let all_digits = GenOpts { length: 8, min_upper: 0, min_lower: 0, min_digits: 8, min_symbols: 0, ..base() };
        let bits = password_entropy_bits(&all_digits).unwrap();
        assert!((bits - 8.0 * 10f64.log2()).abs() < 1e-9, "{bits}");

        // Only "9" is left for the eight required digits: always "99999999".
        let forced = GenOpts { exclude: "012345678".into(), ..all_digits };
        assert_eq!(generate(&forced).unwrap(), "99999999");
        assert_eq!(password_entropy_bits(&forced).unwrap(), 0.0);
    }
}
