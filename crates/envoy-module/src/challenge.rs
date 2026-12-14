//! The module's side of the challenge: checking passes, taking them off the
//! request, and what a client without one is answered.
//!
//! The challenge service issues passes (`controlplane/challenge/token.go`);
//! the format, the host name and the network must agree with it byte for
//! byte. The design is in `docs/design/behavior.md`, section 7.

use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, TryLockError};
use std::time::Instant;

use hmac::{Hmac, KeyInit, Mac};
use mxwaf_engine::behavior::Network;
use sha2::Sha256;

/// The longest pass the challenge service issues.
const MAX_PASS: usize = 512;
/// Clock skew allowed between the service and this module, in seconds.
const SKEW: i64 = 30;
const COOKIE_HTTPS: &[u8] = b"__Host-mxwaf-pass";
const COOKIE_HTTP: &[u8] = b"mxwaf-pass";
const HEADER: &[u8] = b"mxwaf-pass";
/// Passes checked per request: a client should not be able to buy many MAC
/// computations with one request. No honest client sends more than a stale
/// and a fresh one in each of the three places.
const MAX_CHECKED: usize = 6;
/// Longest return path handed to the challenge page, as the service limits it.
const MAX_RETURN: usize = 2048;
/// Two lines of 32-character ids and 43-character keys fit well below this.
const MAX_KEY_FILE: u64 = 1024;
/// How often the request path looks at the key file's metadata.
const LOOK_EVERY_MS: u64 = 5_000;
/// How often the file is read whatever its metadata says: a write can leave
/// size and times as they were on a file system with coarse timestamps.
const READ_EVERY_MS: u64 = 60_000;
/// Fewest milliseconds between two log lines about a key file that fails.
const WARN_EVERY_MS: u64 = 60_000;

pub(crate) const CHALLENGE_NEW: &[u8] = b"/.mxwaf/challenge/new";
pub(crate) const DEMAND_BODY: &[u8] =
    br#"{"reason":"challenge-required","challenge":"/.mxwaf/challenge/new"}"#;

/// One signing key. Without `Debug`: nothing should be able to print it.
#[derive(PartialEq, Eq)]
pub(crate) struct Key {
    id: Vec<u8>,
    secret: [u8; 32],
}

impl Key {
    /// For the waiting room, which signs its own tokens with these keys.
    pub(crate) fn id(&self) -> &[u8] {
        &self.id
    }

    /// HMAC-SHA256 of `data`; the secret itself never leaves this module.
    pub(crate) fn mac(&self, data: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.secret)
            .expect("HMAC takes a key of any length");
        mac.update(data);
        mac.finalize().into_bytes().into()
    }
}

/// Why a pass was refused. The name says nothing of the pass's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Form,
    UnknownKey,
    BadMac,
    BadPayload,
    Lifetime,
    Expired,
    Future,
    OtherHost,
    OtherNetwork,
}

/// What the passes of one request come to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    Passed,
    Missing,
    Invalid,
    Expired,
}

impl Check {
    /// The value of the `result` label, and part of the reason in events.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Missing => "missing",
            Self::Invalid => "invalid",
            Self::Expired => "expired",
        }
    }
}

/// Decodes unpadded base64url strictly. Stricter than Go's `Strict()`, which
/// still skips CR and LF: nothing the service issues holds them, and the
/// design refuses them.
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let (mut bits, mut held) = (0u32, 0u32);
    for &byte in text {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // Unused trailing bits would give one pass several spellings.
    (bits == 0).then_some(out)
}

/// The fields of a payload. Host and network are ASCII without escapes.
struct Payload<'a> {
    iat: i64,
    exp: i64,
    host: &'a [u8],
    net: &'a [u8],
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn space(&mut self) {
        while matches!(self.text.get(self.at), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn byte(&mut self) -> Option<u8> {
        self.space();
        let byte = *self.text.get(self.at)?;
        self.at += 1;
        Some(byte)
    }

    /// A string without escapes: the service writes none for these fields,
    /// and a second spelling of a host name is not to be compared.
    fn string(&mut self) -> Option<&'a [u8]> {
        if self.byte()? != b'"' {
            return None;
        }
        let rest = self.text.get(self.at..)?;
        let end = rest.iter().position(|&b| b == b'"')?;
        let found = &rest[..end];
        if found
            .iter()
            .any(|&b| !(b' '..=b'~').contains(&b) || b == b'\\')
        {
            return None;
        }
        self.at += end + 1;
        Some(found)
    }

    /// A JSON integer: no fraction, exponent or leading zero, as Go's decoder
    /// takes into an integer field.
    fn integer(&mut self) -> Option<i64> {
        self.space();
        let start = self.at;
        if self.text.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        let digits = self.at;
        while self.text.get(self.at).is_some_and(u8::is_ascii_digit) {
            self.at += 1;
        }
        let count = self.at - digits;
        if count == 0 || (count > 1 && self.text[digits] == b'0') {
            return None;
        }
        std::str::from_utf8(&self.text[start..self.at])
            .ok()?
            .parse()
            .ok()
    }
}

/// Exactly the five fields, in any order, each once.
fn payload(text: &[u8]) -> Option<Payload<'_>> {
    let mut reader = Reader { text, at: 0 };
    if reader.byte()? != b'{' {
        return None;
    }
    let (mut v, mut iat, mut exp) = (None, None, None);
    let (mut host, mut net) = (None, None);
    loop {
        let name = reader.string()?;
        if reader.byte()? != b':' {
            return None;
        }
        let repeated = match name {
            b"v" => v.replace(reader.integer()?).is_some(),
            b"iat" => iat.replace(reader.integer()?).is_some(),
            b"exp" => exp.replace(reader.integer()?).is_some(),
            b"host" => host.replace(reader.string()?).is_some(),
            b"net" => net.replace(reader.string()?).is_some(),
            _ => return None,
        };
        if repeated {
            return None;
        }
        match reader.byte()? {
            b',' => {}
            b'}' => break,
            _ => return None,
        }
    }
    reader.space();
    if reader.at != text.len() || v != Some(1) {
        return None;
    }
    Some(Payload {
        iat: iat?,
        exp: exp?,
        host: host?,
        net: net?,
    })
}

/// What a pass is bound to, for the request at hand.
pub(crate) struct Binding {
    host: String,
    net: String,
}

impl Binding {
    /// `None` when the Host is not one a pass can name.
    pub(crate) fn of(host: &[u8], source: Network) -> Option<Self> {
        Some(Self {
            host: canonical_host(host)?,
            net: source.to_string(),
        })
    }
}

/// A Host as passes carry it: `CanonicalHost` in the challenge service. Go's
/// lower-casing also folds a few non-ASCII letters into ASCII; those are
/// refused here, so this only ever refuses more.
fn canonical_host(host: &[u8]) -> Option<String> {
    if !host.is_ascii() {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    let digits = |text: &[u8]| !text.is_empty() && text.iter().all(u8::is_ascii_digit);
    if lower.first() == Some(&b'[') {
        let end = lower.iter().position(|&b| b == b']')?;
        let rest = &lower[end + 1..];
        if !rest.is_empty() && (rest[0] != b':' || !digits(&rest[1..])) {
            return None;
        }
        let address: std::net::Ipv6Addr = std::str::from_utf8(&lower[1..end]).ok()?.parse().ok()?;
        if address.to_ipv4_mapped().is_some() {
            return None;
        }
        return Some(address.to_string());
    }
    let name = match lower.iter().position(|&b| b == b':') {
        Some(colon) => {
            if !digits(&lower[colon + 1..]) {
                return None;
            }
            &lower[..colon]
        }
        None => &lower[..],
    };
    let allowed = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-');
    if name.is_empty() || name.len() > 253 || !name.iter().all(allowed) {
        return None;
    }
    String::from_utf8(name.to_vec()).ok()
}

/// Checks one pass: the form, the key and the MAC before anything in the
/// payload is looked at, then the fields, the times and the binding.
pub(crate) fn verify(
    pass: &[u8],
    keys: &[Key],
    binding: &Binding,
    now: i64,
    max_lifetime: i64,
) -> Result<(), Refusal> {
    if pass.len() > MAX_PASS {
        return Err(Refusal::Form);
    }
    let parts: Vec<&[u8]> = pass.split(|&b| b == b'.').collect();
    let &[version, kid, encoded, mac] = parts.as_slice() else {
        return Err(Refusal::Form);
    };
    if version != b"v1" {
        return Err(Refusal::Form);
    }
    let key = keys
        .iter()
        .find(|key| key.id == kid)
        .ok_or(Refusal::UnknownKey)?;
    let tag = decode(mac).ok_or(Refusal::BadMac)?;
    let signed = &pass[..pass.len() - mac.len() - 1];
    let mut computed =
        <Hmac<Sha256> as KeyInit>::new_from_slice(&key.secret).map_err(|_| Refusal::BadMac)?;
    computed.update(signed);
    // The library's comparison: constant time, and a wrong length is a no.
    computed.verify_slice(&tag).map_err(|_| Refusal::BadMac)?;
    let raw = decode(encoded).ok_or(Refusal::BadPayload)?;
    let fields = payload(&raw).ok_or(Refusal::BadPayload)?;
    let lifetime = fields.exp.checked_sub(fields.iat);
    if lifetime.is_none_or(|lifetime| lifetime < 0 || lifetime > max_lifetime) {
        return Err(Refusal::Lifetime);
    }
    if now > fields.exp.saturating_add(SKEW) {
        return Err(Refusal::Expired);
    }
    if fields.iat > now.saturating_add(SKEW) {
        return Err(Refusal::Future);
    }
    if fields.host != binding.host.as_bytes() {
        return Err(Refusal::OtherHost);
    }
    if fields.net != binding.net.as_bytes() {
        return Err(Refusal::OtherNetwork);
    }
    Ok(())
}

/// The passes a request came with, off its headers.
// Debug for the tests only: it would print them.
#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct Passes {
    found: Vec<Vec<u8>>,
    /// Some were too long or too many to check.
    unchecked: bool,
}

impl Passes {
    fn add(&mut self, pass: &[u8]) {
        if pass.len() > MAX_PASS || self.found.len() >= MAX_CHECKED {
            self.unchecked = true;
        } else {
            self.found.push(pass.to_vec());
        }
    }

    /// Any one valid pass is enough.
    pub(crate) fn check(
        &self,
        keys: &[Key],
        binding: Option<&Binding>,
        now: i64,
        max_lifetime: i64,
    ) -> Check {
        if self.found.is_empty() && !self.unchecked {
            return Check::Missing;
        }
        let mut outcome = Check::Invalid;
        let Some(binding) = binding else {
            return outcome;
        };
        for pass in &self.found {
            match verify(pass, keys, binding, now, max_lifetime) {
                Ok(()) => return Check::Passed,
                Err(Refusal::Expired) => outcome = Check::Expired,
                Err(_) => {}
            }
        }
        outcome
    }
}

/// What taking the passes off a request changed.
#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct Taken {
    pub(crate) passes: Passes,
    /// The `Mxwaf-Pass` header was there.
    pub(crate) header: bool,
    /// The `Cookie` header changed. `Some(None)`: nothing is left of it.
    pub(crate) cookie: Option<Option<Vec<u8>>>,
}

fn cookie_name(segment: &[u8]) -> &[u8] {
    segment
        .split(|&b| b == b'=')
        .next()
        .unwrap_or_default()
        .trim_ascii()
}

/// Takes the passes off `headers`, so that neither the rules nor the backend
/// see them. Other cookies keep their bytes; `Cookie` headers are joined only
/// when one of them changes.
pub(crate) fn take_passes(headers: &mut Vec<(Vec<u8>, Vec<u8>)>) -> Taken {
    let mut taken = Taken::default();
    let mut changed = false;
    let mut kept: Vec<&[u8]> = Vec::new();
    for (name, value) in headers.iter() {
        if name.eq_ignore_ascii_case(HEADER) {
            taken.passes.add(value);
            taken.header = true;
        } else if name.eq_ignore_ascii_case(b"cookie") {
            for segment in value.split(|&b| b == b';') {
                let cookie = cookie_name(segment);
                if cookie == COOKIE_HTTPS || cookie == COOKIE_HTTP {
                    let at = segment.iter().position(|&b| b == b'=');
                    let pass = at.map_or(&b""[..], |at| &segment[at + 1..]);
                    taken.passes.add(pass.trim_ascii());
                    changed = true;
                } else if !segment.trim_ascii().is_empty() {
                    kept.push(segment.trim_ascii());
                }
            }
        }
    }
    if changed {
        let joined = (!kept.is_empty()).then(|| kept.join(&b"; "[..]));
        taken.cookie = Some(joined);
    }
    if taken.header {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case(HEADER));
    }
    if let Some(rewritten) = &taken.cookie {
        let first = headers
            .iter()
            .position(|(name, _)| name.eq_ignore_ascii_case(b"cookie"))
            .unwrap_or(headers.len());
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case(b"cookie"));
        if let Some(value) = rewritten {
            headers.insert(first, (b"cookie".to_vec(), value.clone()));
        }
    }
    taken
}

/// The challenge routes never raise a challenge, or it would loop. Exactly
/// the prefix the control plane routes to the service and one plain segment
/// below it: anything else under `/.mxwaf/` goes to the backend, which must not
/// be reachable without a pass, and neither must `/.mxwaf/challenge/../admin`,
/// its encodings, or `;` parameters a backend might drop, whether or not the
/// proxy normalises paths.
pub(crate) fn is_reserved(uri: &[u8]) -> bool {
    let path = uri.split(|&b| b == b'?').next().unwrap_or_default();
    let Some(rest) = path.strip_prefix(b"/.mxwaf/challenge") else {
        return false;
    };
    let Some(segment) = rest.strip_prefix(b"/") else {
        return rest.is_empty();
    };
    let plain = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    !segment.is_empty() && segment != b"." && segment != b".." && segment.iter().all(plain)
}

fn values<'a>(headers: &'a [(Vec<u8>, Vec<u8>)], name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    headers
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_slice())
}

/// Whether a browser is navigating to this: then it can follow a redirect to
/// the challenge page. A POST never is, a redirect would lose its body.
/// Guessing wrong only changes the answer: both ways need a pass.
pub(crate) fn is_navigation(method: &[u8], headers: &[(Vec<u8>, Vec<u8>)]) -> bool {
    if method != b"GET" && method != b"HEAD" {
        return false;
    }
    let says = |name: &'static [u8], wanted: &'static [u8]| {
        values(headers, name).any(|value| value.trim_ascii().eq_ignore_ascii_case(wanted))
    };
    if values(headers, b"sec-fetch-mode").next().is_some() {
        return says(b"sec-fetch-mode", b"navigate") && says(b"sec-fetch-dest", b"document");
    }
    let html = values(headers, b"accept").any(|value| {
        value
            .to_ascii_lowercase()
            .windows(b"text/html".len())
            .any(|window| window == b"text/html")
    });
    html && values(headers, b"x-requested-with").next().is_none()
}

/// The path and query of a request target: nothing that names another host,
/// and `/` for what a browser would take for one.
fn return_path(uri: &[u8]) -> &[u8] {
    let uri = uri.split(|&b| b == b'#').next().unwrap_or_default();
    let path = if uri.first() == Some(&b'/') {
        uri
    } else {
        // Absolute form: what follows the authority.
        uri.windows(3)
            .position(|window| window == b"://")
            .and_then(|at| {
                let after = &uri[at + 3..];
                after
                    .iter()
                    .position(|&b| b == b'/')
                    .map(|slash| &after[slash..])
            })
            .unwrap_or(b"/")
    };
    if path.len() > MAX_RETURN || path.starts_with(b"//") || path.starts_with(b"/\\") {
        return b"/";
    }
    path
}

/// Where a navigation is sent. Everything but unreserved characters and `/`
/// is percent-encoded: nothing of the request can end the header or the query.
pub(crate) fn challenge_location(uri: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = b"/.mxwaf/challenge?r=".to_vec();
    for &byte in return_path(uri) {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(byte);
        } else {
            out.push(b'%');
            out.push(HEX[usize::from(byte >> 4)]);
            out.push(HEX[usize::from(byte & 15)]);
        }
    }
    out
}

/// Reads a key file: `ParseKeys` in the challenge service, so that both see
/// the same keys. No line of the file is ever quoted in an error.
fn parse_keys(data: &[u8]) -> Result<Vec<Key>, String> {
    let end = data
        .iter()
        .rposition(|&b| b != b'\n')
        .map_or(0, |at| at + 1);
    let mut keys: Vec<Key> = Vec::new();
    for (index, line) in data[..end].split(|&b| b == b'\n').enumerate() {
        let number = index + 1;
        let mut words = line.splitn(2, |&b| b == b' ');
        let (Some(kid), Some(encoded)) = (words.next(), words.next()) else {
            return Err(format!("line {number}: expected `kid base64url-key`"));
        };
        let kid_fits = (1..=32).contains(&kid.len())
            && kid
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if !kid_fits {
            return Err(format!("line {number}: expected `kid base64url-key`"));
        }
        let secret = decode(encoded)
            .and_then(|secret| <[u8; 32]>::try_from(secret).ok())
            .ok_or_else(|| {
                format!("line {number}: the key is not 32 bytes of unpadded base64url")
            })?;
        if keys.iter().any(|key| key.id == kid) {
            return Err(format!("line {number}: the id is given twice"));
        }
        if keys.len() == 2 {
            return Err("the key file holds one or two keys".to_string());
        }
        keys.push(Key {
            id: kid.to_vec(),
            secret,
        });
    }
    Ok(keys)
}

/// What tells one file from another without reading it. The inode and the
/// change time are there for a write that keeps the size and the modification
/// time, and because a Kubernetes volume changes by switching a symbolic link
/// to a new file.
type Stamp = (u64, u64, u64, i64, i64, i64, i64);

fn stamp(metadata: &std::fs::Metadata) -> Stamp {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.size(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x4;
#[cfg(not(target_os = "macos"))]
const O_NONBLOCK: i32 = 0o4000;

/// Reads the keys, following links: Secrets and ConfigMaps are mounted as a
/// chain of them. A regular file only, of a bounded size.
fn read_keys(path: &Path) -> Result<(Vec<Key>, Stamp), String> {
    let failed = |error: std::io::Error| error.to_string();
    // Not blocking, so that a FIFO put there cannot hold up the open: what
    // was opened is what is looked at below.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
        .map_err(failed)?;
    let metadata = file.metadata().map_err(failed)?;
    if !metadata.is_file() {
        return Err("not a regular file".to_string());
    }
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_KEY_FILE + 1), &mut data)
        .map_err(failed)?;
    if data.len() as u64 > MAX_KEY_FILE {
        return Err(format!("larger than {MAX_KEY_FILE} bytes"));
    }
    Ok((parse_keys(&data)?, stamp(&metadata)))
}

struct Watch {
    seen: Stamp,
    read_at: u64,
    warned_at: Option<u64>,
}

/// The keys of one filter configuration, kept up to date with their file.
///
/// Looked after on the request path, by whichever request needs a key when a
/// look is due: others meanwhile use the keys there are, so a stalled file
/// system holds up one worker's request at a time.
pub(crate) struct Keyring {
    path: PathBuf,
    max_lifetime: i64,
    epoch: Instant,
    keys: RwLock<Arc<Vec<Key>>>,
    next_look: AtomicU64,
    watch: Mutex<Watch>,
}

impl Keyring {
    /// Fails when the file cannot be read or is malformed: the configuration
    /// is then refused.
    pub(crate) fn open(path: &Path, max_lifetime: i64) -> Result<Self, String> {
        let (keys, seen) = read_keys(path)
            .map_err(|error| format!("`challenge_key_file` {}: {error}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            max_lifetime,
            epoch: Instant::now(),
            keys: RwLock::new(Arc::new(keys)),
            next_look: AtomicU64::new(LOOK_EVERY_MS),
            watch: Mutex::new(Watch {
                seen,
                read_at: 0,
                warned_at: None,
            }),
        })
    }

    pub(crate) fn max_lifetime(&self) -> i64 {
        self.max_lifetime
    }

    /// The keys to check with, and whether a reload failed just now. A failed
    /// reload keeps the keys there are: dropping them would refuse every
    /// valid pass, and it never lets anything more through than before.
    pub(crate) fn current(&self, now: Instant) -> (Arc<Vec<Key>>, bool) {
        let at = now.saturating_duration_since(self.epoch).as_millis() as u64;
        let due = self.next_look.load(Ordering::Relaxed);
        let failed = at >= due
            && self
                .next_look
                .compare_exchange(
                    due,
                    at + LOOK_EVERY_MS,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            && !self.look(at);
        // Only a whole `Arc` is ever stored, so a poisoned lock is still sound.
        let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        (Arc::clone(&keys), failed)
    }

    /// Returns whether all is well.
    fn look(&self, at: u64) -> bool {
        // Another still looking, its file system stuck: not one more worker.
        let mut watch = match self.watch.try_lock() {
            Ok(watch) => watch,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return true,
        };
        // Through links: `symlink_metadata` would see the link, which stays
        // as it was when a Secret volume switches what it points at.
        let unchanged = std::fs::metadata(&self.path)
            .is_ok_and(|metadata| stamp(&metadata) == watch.seen)
            && at.saturating_sub(watch.read_at) < READ_EVERY_MS;
        if unchanged {
            return true;
        }
        match read_keys(&self.path) {
            Ok((keys, seen)) => {
                let mut held = self.keys.write().unwrap_or_else(PoisonError::into_inner);
                if **held != keys {
                    *held = Arc::new(keys);
                    crate::log::line(
                        crate::log::Level::Info,
                        "mxwaf: reloaded the challenge keys".to_string(),
                    );
                }
                watch.seen = seen;
                watch.read_at = at;
                watch.warned_at = None;
                true
            }
            Err(error) => {
                let quiet = watch
                    .warned_at
                    .is_some_and(|warned| at.saturating_sub(warned) < WARN_EVERY_MS);
                if !quiet {
                    crate::log::line(
                        crate::log::Level::Warn,
                        format!(
                            "mxwaf: `challenge_key_file` {}: {}; keeping the keys in use",
                            self.path.display(),
                            error
                        ),
                    );
                    watch.warned_at = Some(at);
                }
                false
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use super::*;

    const KEY_A: &[u8; 32] = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const KEY_B: &[u8; 32] = b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ENCODED_A: &str = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE";
    const ENCODED_B: &str = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI";
    /// The time `TestPass` in the challenge service uses.
    pub(crate) const T0: i64 = 1_800_000_000;
    /// Computed outside this code (Python's `hmac` and `base64`, not Go, and
    /// not the `hmac` crate), over the payload as Go's `json.Marshal` writes
    /// `passPayload`: fields in struct order, no spaces. Issued at `T0` for 30
    /// minutes under `k1`, with the keys of `token_test.go`.
    const VECTOR_V4: &str = "v1.k1.eyJ2IjoxLCJpYXQiOjE4MDAwMDAwMDAsImV4cCI6MTgwMDAwMTgwMCwiaG9zdCI6InNob3AuZXhhbXBsZSIsIm5ldCI6IjIwMy4wLjExMy4wLzI0In0.feOwDB431zCFeXuNJh0L1kn0GeAikagcYNniz1XyGKQ";
    const VECTOR_V6: &str = "v1.k2.eyJ2IjoxLCJpYXQiOjE4MDAwMDAwMDAsImV4cCI6MTgwMDAwMTgwMCwiaG9zdCI6IjIwMDE6ZGI4OjoxIiwibmV0IjoiMjAwMTpkYjg6MTo6LzQ4In0.KHYJZs4XeQrOeIMQpGWAO53k5WRQN4P-9LTJaA5S7fM";

    fn encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let mut bits = 0u32;
            for (index, &byte) in chunk.iter().enumerate() {
                bits |= u32::from(byte) << (16 - 8 * index);
            }
            for index in 0..=chunk.len() {
                out.push(char::from(
                    ALPHABET[(bits >> (18 - 6 * index)) as usize & 63],
                ));
            }
        }
        out
    }

    /// `IssuePass` of the challenge service, for any payload text.
    fn sign(kid: &str, secret: &[u8; 32], payload: &str) -> String {
        let signed = format!("v1.{kid}.{}", encode(payload.as_bytes()));
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("any length");
        mac.update(signed.as_bytes());
        format!("{signed}.{}", encode(&mac.finalize().into_bytes()))
    }

    fn fields(iat: i64, exp: i64, host: &str, net: &str) -> String {
        format!(r#"{{"v":1,"iat":{iat},"exp":{exp},"host":"{host}","net":"{net}"}}"#)
    }

    /// A pass for `shop.example` and 203.0.113.0/24, issued at `iat`.
    pub(crate) fn pass_at(iat: i64) -> String {
        sign(
            "k1",
            KEY_A,
            &fields(iat, iat + 1800, "shop.example", "203.0.113.0/24"),
        )
    }

    fn keys() -> Vec<Key> {
        parse_keys(format!("k1 {ENCODED_A}\nk2 {ENCODED_B}\n").as_bytes()).expect("valid")
    }

    fn source(address: &str) -> Network {
        Network::of(address.parse::<IpAddr>().expect("address"))
    }

    fn binding(host: &str, address: &str) -> Binding {
        Binding::of(host.as_bytes(), source(address)).expect("host")
    }

    fn check(pass: &str, host: &str, address: &str, now: i64) -> Result<(), Refusal> {
        verify(pass.as_bytes(), &keys(), &binding(host, address), now, 3600)
    }

    /// A key file in a directory of its own.
    pub(crate) fn key_file(tag: &str, text: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mxwaf-keys-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let file = dir.join("keys");
        std::fs::write(&file, text).expect("write");
        file
    }

    pub(crate) fn good_key_text() -> String {
        format!("k1 {ENCODED_A}\nk2 {ENCODED_B}\n")
    }

    #[test]
    fn passes_made_outside_this_code_are_accepted() {
        assert_eq!(
            check(VECTOR_V4, "shop.example", "203.0.113.7", T0 + 60),
            Ok(())
        );
        assert_eq!(
            check(VECTOR_V6, "[2001:DB8::1]:443", "2001:db8:1:2::9", T0),
            Ok(())
        );
        // What this module's own test signer makes is the same bytes.
        assert_eq!(
            sign(
                "k1",
                KEY_A,
                &fields(T0, T0 + 1800, "shop.example", "203.0.113.0/24")
            ),
            VECTOR_V4
        );
    }

    #[test]
    fn host_and_network_are_read_as_the_challenge_service_reads_them() {
        // The table of `TestCanonicalHostAndNetwork`, with this project's
        // example addresses.
        for (given, wanted) in [
            ("Shop.Example:8443", "shop.example"),
            ("[2001:DB8::1]:443", "2001:db8::1"),
            ("a-b.c", "a-b.c"),
            ("[2001:db8:0:0:1:0:0:1]", "2001:db8::1:0:0:1"),
            ("[::10.0.0.1]", "::a00:1"),
            ("10.0.0.1:80", "10.0.0.1"),
        ] {
            assert_eq!(
                canonical_host(given.as_bytes()).as_deref(),
                Some(wanted),
                "{given}"
            );
        }
        for bad in [
            "",
            "a b",
            "a:",
            "a:x",
            "[::1",
            "evil.example/x",
            "a\nb",
            "[::1]evil",
            "[::1]:",
            "[10.0.0.1]",
            "[::ffff:10.0.0.1]",
            "[fe80::1%en0]",
            "a:1:2",
            ":80",
            "\u{212a}.example",
        ] {
            assert_eq!(canonical_host(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(
            canonical_host("a".repeat(253).as_bytes()).map(|h| h.len()),
            Some(253)
        );
        assert_eq!(canonical_host("a".repeat(254).as_bytes()), None);
        for (address, wanted) in [
            ("::ffff:203.0.113.9", "203.0.113.0/24"),
            ("2001:db8:1:2::9", "2001:db8:1::/48"),
            ("64:ff9b::cb00:7109", "203.0.113.0/24"),
        ] {
            assert_eq!(source(address).to_string(), wanted);
        }
    }

    #[test]
    fn every_way_a_pass_can_be_wrong_is_refused() {
        let good = pass_at(T0);
        let host = "shop.example";
        let client = "203.0.113.7";
        let run = |pass: &str| check(pass, host, client, T0);
        assert_eq!(run(&good), Ok(()));
        // The rest of the network, and the host in another spelling.
        assert_eq!(
            check(&good, "SHOP.example:443", "203.0.113.200", T0),
            Ok(())
        );
        // The binding.
        assert_eq!(
            check(&good, host, "198.51.100.7", T0),
            Err(Refusal::OtherNetwork)
        );
        assert_eq!(
            check(&good, "other.example", client, T0),
            Err(Refusal::OtherHost)
        );
        // Times, at their edges.
        assert_eq!(check(&good, host, client, T0 + 1800 + 30), Ok(()));
        assert_eq!(
            check(&good, host, client, T0 + 1800 + 31),
            Err(Refusal::Expired)
        );
        assert_eq!(check(&good, host, client, T0 - 30), Ok(()));
        assert_eq!(check(&good, host, client, T0 - 31), Err(Refusal::Future));
        let at = |iat, exp| sign("k1", KEY_A, &fields(iat, exp, host, "203.0.113.0/24"));
        assert_eq!(run(&at(T0, T0 + 3600)), Ok(()));
        assert_eq!(run(&at(T0, T0 + 3601)), Err(Refusal::Lifetime));
        assert_eq!(run(&at(T0, T0 - 1)), Err(Refusal::Lifetime));
        assert_eq!(run(&at(i64::MIN, i64::MAX)), Err(Refusal::Lifetime));
        // The form.
        assert_eq!(run(""), Err(Refusal::Form));
        assert_eq!(run("v1.k1.x"), Err(Refusal::Form));
        assert_eq!(run(&good.replacen("v1.", "v2.", 1)), Err(Refusal::Form));
        assert_eq!(run(&format!("{good}.x")), Err(Refusal::Form));
        let long = format!("{good}{}", "A".repeat(MAX_PASS - good.len() + 1));
        assert_eq!(long.len(), MAX_PASS + 1);
        assert_eq!(run(&long), Err(Refusal::Form));
        // Keys.
        assert_eq!(
            run(&good.replacen(".k1.", ".k3.", 1)),
            Err(Refusal::UnknownKey)
        );
        assert_eq!(run(&good.replacen(".k1.", ".k2.", 1)), Err(Refusal::BadMac));
        assert_eq!(
            run(&sign(
                "k1",
                KEY_B,
                &fields(T0, T0 + 60, host, "203.0.113.0/24")
            )),
            Err(Refusal::BadMac)
        );
        assert_eq!(
            run(&sign(
                "k2",
                KEY_B,
                &fields(T0, T0 + 60, host, "203.0.113.0/24")
            )),
            Ok(())
        );
        // The MAC: another byte, a short one, none, and other spellings.
        let (signed, mac) = good.rsplit_once('.').expect("four parts");
        let changed = if mac.starts_with('A') { 'B' } else { 'A' };
        let bad_first = format!("{signed}.{changed}{}", &mac[1..]);
        assert_eq!(run(&bad_first), Err(Refusal::BadMac));
        assert_eq!(
            run(&format!("{signed}.{}", &mac[..20])),
            Err(Refusal::BadMac)
        );
        assert_eq!(run(&format!("{signed}.")), Err(Refusal::BadMac));
        assert_eq!(run(&format!("{signed}.{mac}=")), Err(Refusal::BadMac));
        assert_eq!(run(&format!("{signed}.{mac}\n")), Err(Refusal::BadMac));
        assert_eq!(run(&format!("{signed}.{mac}\r")), Err(Refusal::BadMac));
        // Stray trailing bits: 32 bytes leave two of the last character unused.
        let last = mac.chars().last().expect("not empty");
        assert!(matches!(
            last,
            'A' | 'E'
                | 'I'
                | 'M'
                | 'Q'
                | 'U'
                | 'Y'
                | 'c'
                | 'g'
                | 'k'
                | 'o'
                | 's'
                | 'w'
                | '0'
                | '4'
                | '8'
        ));
        let next = char::from(last as u8 + 1);
        let stray = format!("{signed}.{}{next}", &mac[..mac.len() - 1]);
        assert_eq!(run(&stray), Err(Refusal::BadMac));
    }

    #[test]
    fn a_payload_is_read_strictly_even_under_a_valid_mac() {
        let base = format!(
            r#""v":1,"iat":{T0},"exp":{},"host":"shop.example","net":"203.0.113.0/24""#,
            T0 + 60
        );
        let forged = |payload: &str| {
            check(
                &sign("k1", KEY_A, payload),
                "shop.example",
                "203.0.113.7",
                T0,
            )
        };
        assert_eq!(forged(&format!("{{{base}}}")), Ok(()));
        // Go's decoder takes these too: another order, and spaces.
        assert_eq!(
            forged(&format!(
                r#" {{ "net":"203.0.113.0/24", "host":"shop.example", "exp":{}, "iat":{T0}, "v":1 }} "#,
                T0 + 60
            )),
            Ok(())
        );
        for (what, payload) in [
            ("extra field", format!(r#"{{{base},"admin":true}}"#)),
            (
                "repeated field",
                format!(r#"{{{base},"host":"other.example"}}"#),
            ),
            ("repeated same", format!(r#"{{{base},"v":1}}"#)),
            (
                "case variant",
                format!("{{{}}}", base.replace("\"host\"", "\"HOST\"")),
            ),
            (
                "missing field",
                format!("{{{}}}", base.replace(r#","net":"203.0.113.0/24""#, "")),
            ),
            (
                "version 2",
                format!("{{{}}}", base.replace(r#""v":1"#, r#""v":2"#)),
            ),
            (
                "version text",
                format!("{{{}}}", base.replace(r#""v":1"#, r#""v":"1""#)),
            ),
            (
                "version float",
                format!("{{{}}}", base.replace(r#""v":1"#, r#""v":1.0"#)),
            ),
            (
                "version exponent",
                format!("{{{}}}", base.replace(r#""v":1"#, r#""v":1e0"#)),
            ),
            (
                "version leading zero",
                format!("{{{}}}", base.replace(r#""v":1"#, r#""v":01"#)),
            ),
            (
                "null",
                format!("{{{}}}", base.replace(r#""v":1"#, r#""v":null"#)),
            ),
            (
                "number as host",
                format!("{{{}}}", base.replace(r#""shop.example""#, "1")),
            ),
            ("trailing bytes", format!("{{{base}}}x")),
            ("two objects", format!("{{{base}}}{{}}")),
            ("trailing comma", format!("{{{base},}}")),
            ("no closing", format!("{{{base}")),
            (
                "escape",
                format!("{{{}}}", base.replace("shop.example", "shop\\u002eexample")),
            ),
            ("array", format!("[{base}]")),
            (
                "huge number",
                format!(
                    "{{{}}}",
                    base.replace(&T0.to_string(), "99999999999999999999")
                ),
            ),
            ("empty", String::new()),
            ("empty object", "{}".to_string()),
        ] {
            assert_eq!(forged(&payload), Err(Refusal::BadPayload), "{what}");
        }
    }

    #[test]
    fn decoding_is_strict() {
        assert_eq!(decode(b"").as_deref(), Some(&b""[..]));
        assert_eq!(decode(b"YQ").as_deref(), Some(&b"a"[..]));
        assert_eq!(decode(b"YWE").as_deref(), Some(&b"aa"[..]));
        assert_eq!(decode(b"YWFh").as_deref(), Some(&b"aaa"[..]));
        assert_eq!(decode(b"-_-_").as_deref(), Some(&[0xfb, 0xff, 0xbf][..]));
        for bad in [
            &b"Y"[..],
            b"YQ==",
            b"YR",
            b"YWF",
            b"YW\nE",
            b"YWE\n",
            b"YWE\r",
            b"YW+E",
            b"YW/E",
            b"YW E",
        ] {
            assert_eq!(decode(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    fn pairs(headers: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        headers
            .iter()
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn passes_come_off_the_headers_and_other_cookies_stay() {
        let mut headers = pairs(&[
            ("host", "shop.example"),
            ("cookie", "a=1; __Host-mxwaf-pass=one; b=two=2;c=3"),
            ("Mxwaf-Pass", "three"),
            ("x-other", "mxwaf-pass=stays"),
        ]);
        let taken = take_passes(&mut headers);
        assert!(taken.header);
        assert_eq!(taken.cookie, Some(Some(b"a=1; b=two=2; c=3".to_vec())));
        assert_eq!(taken.passes.found, [b"one".to_vec(), b"three".to_vec()]);
        assert_eq!(
            headers,
            pairs(&[
                ("host", "shop.example"),
                ("cookie", "a=1; b=two=2; c=3"),
                ("x-other", "mxwaf-pass=stays"),
            ])
        );
    }

    #[test]
    fn a_cookie_header_of_passes_only_goes_entirely() {
        let mut headers = pairs(&[("cookie", "mxwaf-pass=one;__Host-mxwaf-pass=two")]);
        let taken = take_passes(&mut headers);
        assert_eq!(taken.cookie, Some(None));
        assert!(headers.is_empty());
        assert_eq!(taken.passes.found, [b"one".to_vec(), b"two".to_vec()]);
    }

    #[test]
    fn cookies_without_a_pass_are_left_byte_for_byte() {
        let original = pairs(&[
            ("cookie", "a=1;b=2 ;  ; x-mxwaf-pass=3; MXWAF-PASS=4"),
            ("cookie", "c=5"),
        ]);
        let mut headers = original.clone();
        let taken = take_passes(&mut headers);
        assert_eq!(taken, Taken::default());
        assert_eq!(headers, original);
    }

    #[test]
    fn several_cookie_headers_are_joined_when_one_changes() {
        let mut headers = pairs(&[
            ("cookie", "a=1"),
            ("x", "y"),
            ("cookie", "mxwaf-pass=one; b=2"),
        ]);
        let taken = take_passes(&mut headers);
        assert_eq!(taken.cookie, Some(Some(b"a=1; b=2".to_vec())));
        assert_eq!(headers, pairs(&[("cookie", "a=1; b=2"), ("x", "y")]));
    }

    #[test]
    fn one_valid_pass_is_enough_and_the_checks_are_bounded() {
        let keys = keys();
        let bound = binding("shop.example", "203.0.113.7");
        let good = pass_at(T0);
        let result = |passes: &Passes| passes.check(&keys, Some(&bound), T0, 3600);
        assert_eq!(result(&Passes::default()), Check::Missing);
        let mut headers = pairs(&[
            (
                "cookie",
                &format!("mxwaf-pass=junk; __Host-mxwaf-pass={good}"),
            ),
            ("mxwaf-pass", "also-junk"),
        ]);
        assert_eq!(result(&take_passes(&mut headers).passes), Check::Passed);
        let mut bad = pairs(&[("mxwaf-pass", "junk")]);
        assert_eq!(result(&take_passes(&mut bad).passes), Check::Invalid);
        let mut stale = pairs(&[("mxwaf-pass", "junk"), ("mxwaf-pass", &pass_at(T0 - 7200))]);
        assert_eq!(result(&take_passes(&mut stale).passes), Check::Expired);
        // A Host no pass can name.
        let passes = take_passes(&mut pairs(&[("mxwaf-pass", &good)])).passes;
        assert_eq!(passes.check(&keys, None, T0, 3600), Check::Invalid);
        // Too long to keep, and past the bound: told apart from none at all.
        let long = "a".repeat(MAX_PASS + 1);
        let passes = take_passes(&mut pairs(&[("mxwaf-pass", &long)])).passes;
        assert!(passes.found.is_empty());
        assert_eq!(result(&passes), Check::Invalid);
        let mut many: Vec<(&str, &str)> = vec![("mxwaf-pass", "junk"); MAX_CHECKED];
        many.push(("mxwaf-pass", &good));
        let mut many = pairs(&many);
        let passes = take_passes(&mut many).passes;
        assert_eq!(passes.found.len(), MAX_CHECKED);
        assert!(many.is_empty());
        assert_eq!(result(&passes), Check::Invalid);
    }

    #[test]
    fn navigations_are_told_from_the_rest() {
        let nav = |method: &str, headers: &[(&str, &str)]| {
            is_navigation(method.as_bytes(), &pairs(headers))
        };
        let fetch = [
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ];
        assert!(nav("GET", &fetch));
        assert!(nav("HEAD", &fetch));
        // A form post is a navigation to the browser; a redirect loses its body.
        assert!(!nav("POST", &fetch));
        assert!(!nav("GET", &[("sec-fetch-mode", "navigate")]));
        assert!(!nav(
            "GET",
            &[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "iframe")]
        ));
        assert!(!nav(
            "GET",
            &[
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "empty"),
                ("accept", "text/html")
            ]
        ));
        // Without the metadata, the older reading.
        assert!(nav("GET", &[("accept", "text/html,application/xhtml+xml")]));
        assert!(nav("HEAD", &[("Accept", "TEXT/HTML")]));
        assert!(!nav("GET", &[("accept", "application/json")]));
        assert!(!nav("GET", &[]));
        assert!(!nav("POST", &[("accept", "text/html")]));
        assert!(!nav(
            "GET",
            &[
                ("accept", "text/html"),
                ("x-requested-with", "XMLHttpRequest")
            ]
        ));
    }

    #[test]
    fn the_return_path_is_encoded_and_stays_on_this_host() {
        let location =
            |uri: &str| String::from_utf8(challenge_location(uri.as_bytes())).expect("ASCII");
        let at = |r: &str| format!("/.mxwaf/challenge?r={r}");
        assert_eq!(location("/"), at("/"));
        assert_eq!(location("/a/b.c-d_e~f"), at("/a/b.c-d_e~f"));
        assert_eq!(
            location("/a?x=1&y=%2F b+c"),
            at("/a%3Fx%3D1%26y%3D%252F%20b%2Bc")
        );
        assert_eq!(
            location("/a?next=https://evil.example/"),
            at("/a%3Fnext%3Dhttps%3A//evil.example/")
        );
        // Nothing can end the header.
        assert_eq!(
            location("/a\r\nSet-Cookie: x=1"),
            at("/a%0D%0ASet-Cookie%3A%20x%3D1")
        );
        assert_eq!(location("/\u{e9}"), at("/%C3%A9"));
        assert_eq!(location("/a#frag"), at("/a"));
        // Only a path and query, and none a browser takes for another host.
        assert_eq!(location("https://evil.example/a?b=1"), at("/a%3Fb%3D1"));
        assert_eq!(location("https://evil.example"), at("/"));
        assert_eq!(location("evil.example:443"), at("/"));
        assert_eq!(location("*"), at("/"));
        assert_eq!(location("//evil.example/a"), at("/"));
        assert_eq!(location("/\\evil.example"), at("/"));
        assert_eq!(location(""), at("/"));
        // Encoded slashes stay encoded twice over: `/%2F` is a path here.
        assert_eq!(
            location("/%2F%2Fevil.example"),
            at("/%252F%252Fevil.example")
        );
        assert_eq!(location(&format!("/{}", "a".repeat(MAX_RETURN))), at("/"));
        let longest = format!("/{}", "a".repeat(MAX_RETURN - 1));
        assert_eq!(location(&longest), at(&longest));
    }

    #[test]
    fn only_plain_paths_under_the_reserved_prefix_are_exempt() {
        for good in [
            "/.mxwaf/challenge",
            "/.mxwaf/challenge?r=/a%2F..",
            "/.mxwaf/challenge/new",
            "/.mxwaf/challenge/verify",
            "/.mxwaf/challenge/page.js",
        ] {
            assert!(is_reserved(good.as_bytes()), "{good}");
        }
        for bad in [
            "/",
            "/.mxwaf",
            "/.mxwafx/a",
            "/.MXWAF/challenge",
            "/a/.mxwaf/challenge",
            "//.mxwaf/challenge",
            "/.mxwaf/",
            "/.mxwaf/../admin",
            "/.mxwaf/./admin",
            "/.mxwaf/a/../../admin",
            "/.mxwaf/%2e%2e/admin",
            "/.mxwaf/..%2fadmin",
            "/.mxwaf/..;/admin",
            "/.mxwaf/a//b",
            "/.mxwaf/..\\admin",
        ] {
            assert!(!is_reserved(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn the_key_file_is_read_as_the_challenge_service_reads_it() {
        let a = ENCODED_A;
        let b = ENCODED_B;
        let parsed = parse_keys(format!("k1 {a}\nk2 {b}\n").as_bytes()).expect("valid");
        assert_eq!(parsed.len(), 2);
        assert_eq!(&parsed[1].secret, KEY_B);
        // The newline ending is optional and repeatable, as `TrimRight` has it.
        for text in [format!("k1 {a}"), format!("k1 {a}\n\n")] {
            assert_eq!(parse_keys(text.as_bytes()).expect("valid").len(), 1);
        }
        let stray = format!("{}{}", &a[..a.len() - 1], "F");
        let padded = format!("{a}=");
        let short = encode(b"short");
        for (what, text) in [
            ("empty", String::new()),
            ("only a newline", "\n".to_string()),
            ("three keys", format!("a {a}\nb {a}\nc {a}\n")),
            ("short key", format!("k1 {short}\n")),
            ("padded", format!("k1 {padded}\n")),
            ("bad kid", format!("k/1 {a}\n")),
            ("long kid", format!("{} {a}\n", "k".repeat(33))),
            ("empty kid", format!(" {a}\n")),
            ("same kid", format!("k1 {a}\nk1 {b}\n")),
            ("no key", "k1\n".to_string()),
            ("extra word", format!("k1 {a} x\n")),
            ("CRLF", format!("k1 {a}\r\n")),
            ("stray bits", format!("k1 {stray}\n")),
            ("blank line between", format!("k1 {a}\n\nk2 {b}\n")),
            ("tab", format!("k1\t{a}\n")),
        ] {
            assert!(parse_keys(text.as_bytes()).is_err(), "{what}");
        }
    }

    #[test]
    fn opening_refuses_what_cannot_be_used_and_never_quotes_it() {
        let path = key_file("open", "k1 not-a-secret-but-malformed\n");
        let refused = Keyring::open(&path, 3600).err().expect("refused");
        assert!(!refused.contains("not-a-secret"), "{refused}");
        assert!(Keyring::open(Path::new("/nonexistent/mxwaf/keys"), 3600).is_err());
        // Not a regular file.
        assert!(Keyring::open(path.parent().expect("dir"), 3600).is_err());
        // Over the size limit, whatever it holds.
        let big = key_file("big", &"\n".repeat(MAX_KEY_FILE as usize + 1));
        assert!(Keyring::open(&big, 3600).is_err());
        for file in [path, big] {
            std::fs::remove_dir_all(file.parent().expect("dir")).ok();
        }
    }

    fn secrets(ring: &Keyring, at: Instant) -> (Vec<Vec<u8>>, bool) {
        let (keys, failed) = ring.current(at);
        (keys.iter().map(|key| key.id.clone()).collect(), failed)
    }

    fn after(ring: &Keyring, ms: u64) -> Instant {
        ring.epoch + Duration::from_millis(ms)
    }

    #[test]
    fn a_rotated_file_is_picked_up_at_the_next_look() {
        let path = key_file("rotate", &format!("k1 {ENCODED_A}\n"));
        let ring = Keyring::open(&path, 3600).expect("valid");
        assert_eq!(ring.max_lifetime(), 3600);
        std::fs::write(&path, format!("k2 {ENCODED_B}\nk1 {ENCODED_A}\n")).expect("write");
        // Not looked at before it is due.
        assert_eq!(secrets(&ring, after(&ring, 1)).0, [b"k1".to_vec()]);
        let (seen, failed) = secrets(&ring, after(&ring, LOOK_EVERY_MS));
        assert_eq!(seen, [b"k2".to_vec(), b"k1".to_vec()]);
        assert!(!failed);
        // The next look comes a whole interval later.
        std::fs::write(&path, format!("k2 {ENCODED_B}\n")).expect("write");
        assert_eq!(secrets(&ring, after(&ring, LOOK_EVERY_MS + 1)).0.len(), 2);
        assert_eq!(secrets(&ring, after(&ring, 2 * LOOK_EVERY_MS)).0.len(), 1);
        std::fs::remove_dir_all(path.parent().expect("dir")).ok();
    }

    #[test]
    fn a_failed_reload_keeps_the_keys_and_says_so() {
        let path = key_file("failed", &format!("k1 {ENCODED_A}\n"));
        let ring = Keyring::open(&path, 3600).expect("valid");
        std::fs::write(&path, "garbage\n").expect("write");
        let (seen, failed) = secrets(&ring, after(&ring, LOOK_EVERY_MS));
        assert_eq!(seen, [b"k1".to_vec()]);
        assert!(failed);
        std::fs::remove_file(&path).expect("remove");
        let (seen, failed) = secrets(&ring, after(&ring, 2 * LOOK_EVERY_MS));
        assert_eq!(seen, [b"k1".to_vec()]);
        assert!(failed);
        // Repaired: the same look-up works again, with the new content.
        std::fs::write(&path, format!("k2 {ENCODED_B}\n")).expect("write");
        let (seen, failed) = secrets(&ring, after(&ring, 3 * LOOK_EVERY_MS));
        assert_eq!(seen, [b"k2".to_vec()]);
        assert!(!failed);
        std::fs::remove_dir_all(path.parent().expect("dir")).ok();
    }

    /// How a Kubernetes volume changes: `keys` -> `..data/keys`, and `..data`
    /// is a link switched to a new directory by a rename.
    #[test]
    fn a_secret_volume_switching_its_link_is_seen() {
        use std::os::unix::fs::symlink;
        let path = key_file("volume", &format!("k1 {ENCODED_A}\n"));
        let root = path.parent().expect("dir").to_path_buf();
        std::fs::remove_file(&path).expect("remove");
        let version = |name: &str, text: &str| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).expect("directory");
            std::fs::write(dir.join("keys"), text).expect("write");
        };
        version("..v1", &format!("k1 {ENCODED_A}\n"));
        symlink("..v1", root.join("..data")).expect("link");
        symlink("..data/keys", &path).expect("link");
        let ring = Keyring::open(&path, 3600).expect("through links");
        assert_eq!(secrets(&ring, after(&ring, 0)).0, [b"k1".to_vec()]);
        version("..v2", &format!("k2 {ENCODED_B}\n"));
        symlink("..v2", root.join("..data_tmp")).expect("link");
        std::fs::rename(root.join("..data_tmp"), root.join("..data")).expect("switch");
        let (seen, failed) = secrets(&ring, after(&ring, LOOK_EVERY_MS));
        assert_eq!(seen, [b"k2".to_vec()]);
        assert!(!failed);
        std::fs::remove_dir_all(&root).ok();
    }

    /// Size and times restored: only the inode or the change time differs on
    /// this file system; and the periodic read is there should neither.
    #[test]
    fn a_change_with_the_same_size_and_time_is_seen_by_the_periodic_read() {
        let path = key_file("same", &format!("k1 {ENCODED_A}\n"));
        let ring = Keyring::open(&path, 3600).expect("valid");
        // Pretend the metadata was seen after this change, as a coarse file
        // system could report it: the stamp alone would call it unchanged.
        std::fs::write(&path, format!("k2 {ENCODED_B}\n")).expect("write");
        {
            let mut watch = ring.watch.lock().expect("not poisoned");
            watch.seen = stamp(&std::fs::metadata(&path).expect("metadata"));
            watch.read_at = LOOK_EVERY_MS;
        }
        assert_eq!(
            secrets(&ring, after(&ring, LOOK_EVERY_MS)).0,
            [b"k1".to_vec()]
        );
        let (seen, _) = secrets(&ring, after(&ring, LOOK_EVERY_MS + READ_EVERY_MS));
        assert_eq!(seen, [b"k2".to_vec()]);
        std::fs::remove_dir_all(path.parent().expect("dir")).ok();
    }

    #[test]
    fn a_rotation_keeps_both_keys_valid_until_the_old_one_goes() {
        let path = key_file("both", &good_key_text());
        let ring = Keyring::open(&path, 3600).expect("valid");
        let (keys, _) = ring.current(ring.epoch);
        let bound = binding("shop.example", "203.0.113.7");
        assert_eq!(
            verify(VECTOR_V4.as_bytes(), &keys, &bound, T0, 3600),
            Ok(())
        );
        std::fs::write(&path, format!("k2 {ENCODED_B}\n")).expect("write");
        let (keys, _) = ring.current(after(&ring, LOOK_EVERY_MS));
        assert_eq!(
            verify(VECTOR_V4.as_bytes(), &keys, &bound, T0, 3600),
            Err(Refusal::UnknownKey)
        );
        std::fs::remove_dir_all(path.parent().expect("dir")).ok();
    }
}
