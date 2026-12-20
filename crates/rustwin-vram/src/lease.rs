//! Frozen wire format `cap-lease/1` — Broker-Issued Capability Leases with HMAC-SHA256
//! authentication, CaMeL Red Line taint isolation, Irreversible External human-confirmation gate,
//! and Amazon Kani formal verification proofs.
//!
//! 100% pure platform-independent Rust (zero external crates, zero Windows-only imports).
//! Compiles standalone under `rustc --edition=2024 --crate-type=lib --cfg kani`.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Frozen capability lease protocol identifier.
pub const CAP_LEASE_PROTOCOL: &str = "cap-lease/1";

/// Origin of the instruction / data driving an agent action.
///
/// Only `LocalUser` and `Broker` are trusted control planes. `Voice` is explicitly untrusted
/// (voice-injection defense alongside `Web`, `Document`, and `ExternalMcp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintSource {
    LocalUser,
    Broker,
    Voice,
    Web,
    Document,
    ExternalMcp,
}

impl TaintSource {
    /// Returns `true` ONLY for `LocalUser` and `Broker`.
    /// `Voice`, `Web`, `Document`, and `ExternalMcp` are always untrusted.
    #[inline]
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::LocalUser | Self::Broker)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalUser => "local_user",
            Self::Broker => "broker",
            Self::Voice => "voice",
            Self::Web => "web",
            Self::Document => "document",
            Self::ExternalMcp => "external_mcp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local_user" | "localuser" | "user" => Some(Self::LocalUser),
            "broker" => Some(Self::Broker),
            "voice" => Some(Self::Voice),
            "web" => Some(Self::Web),
            "document" | "doc" => Some(Self::Document),
            "external_mcp" | "externalmcp" | "mcp" => Some(Self::ExternalMcp),
            _ => None,
        }
    }
}

/// Isolation enforcement mode attached to a capability lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementMode {
    OsEnforcedAppContainer,
    Advisory,
}

impl EnforcementMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsEnforcedAppContainer => "os_enforced_appcontainer",
            Self::Advisory => "advisory",
        }
    }
}

/// Side-effect classification for lease authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectClass {
    ReadOnly,
    ReversibleFs,
    ReversibleRegistry,
    ProcessControl,
    IrreversibleExternal,
}

impl EffectClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ReversibleFs => "reversible_fs",
            Self::ReversibleRegistry => "reversible_registry",
            Self::ProcessControl => "process_control",
            Self::IrreversibleExternal => "irreversible_external",
        }
    }
}

/// Fail-closed denial reason returned by [`LeaseBroker::authorize_action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseDenial {
    NotFound,
    Revoked,
    InvalidMac,
    Expired,
    ActionBudgetExhausted,
    EffectNotAllowed,
    TaintDenied,
    HumanConfirmRequired,
}

impl LeaseDenial {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotFound => "LEASE_NOT_FOUND",
            Self::Revoked => "LEASE_REVOKED",
            Self::InvalidMac => "INVALID_MAC",
            Self::Expired => "LEASE_EXPIRED",
            Self::ActionBudgetExhausted => "ACTION_BUDGET_EXHAUSTED",
            Self::EffectNotAllowed => "EFFECT_NOT_ALLOWED",
            Self::TaintDenied => "TAINT_DENIED",
            Self::HumanConfirmRequired => "HUMAN_CONFIRM_REQUIRED",
        }
    }
}

impl fmt::Display for LeaseDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Frozen `cap-lease/1` capability lease token issued and authenticated by [`LeaseBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityLease {
    pub protocol: &'static str,
    pub lease_id: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
    pub enforcement: EnforcementMode,
    pub taint_source: TaintSource,
    pub allowed_effects: Vec<EffectClass>,
    pub allowed_roots: Vec<String>,
    pub max_actions: u32,
    pub actions_used: u32,
    pub broker_mac_hex: String,
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256 + Constant-Time Compare
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().enumerate().take(16) {
        let j = i * 4;
        *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut pad = [0u8; 64];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    if rem.len() >= 56 {
        sha256_compress(&mut state, &pad);
        pad = [0u8; 64];
    }
    pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &pad);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Encodes bytes as lowercase hexadecimal.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes the lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha256(data))
}

/// Computes RFC 2104 HMAC-SHA256 over `msg` using `secret`.
pub fn hmac_sha256(secret: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let hashed = sha256(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Computes RFC 2104 HMAC-SHA256 and returns lowercase 64-char hex.
pub fn hmac_sha256_hex(secret: &[u8], msg: &[u8]) -> String {
    bytes_to_hex(&hmac_sha256(secret, msg))
}

/// Constant-time byte-slice equality (no early exit on content mismatch).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// Pure Policy Evaluation Kernel (Directly Verified by Amazon Kani)
// ============================================================================

/// Evaluates all `cap-lease/1` invariants on a lease after MAC verification.
///
/// Order of fail-closed checks:
/// 1. `!revoked`
/// 2. `mac_valid`
/// 3. `now <= expires_at`
/// 4. `actions_used < max_actions`
/// 5. `effect_allowed` (`effect` in `allowed_effects`)
/// 6. CaMeL Red Line: `!taint_source.is_trusted() && effect != EffectClass::ReadOnly` -> `TaintDenied`
/// 7. Irreversible Gate: `effect == EffectClass::IrreversibleExternal && !human_confirmed_irreversible` -> `HumanConfirmRequired`
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lease_policy(
    revoked: bool,
    mac_valid: bool,
    now: u64,
    expires_at: u64,
    actions_used: u32,
    max_actions: u32,
    enforcement: EnforcementMode,
    taint_source: TaintSource,
    effect_allowed: bool,
    effect: EffectClass,
    human_confirmed_irreversible: bool,
) -> Result<EnforcementMode, LeaseDenial> {
    if revoked {
        return Err(LeaseDenial::Revoked);
    }
    if !mac_valid {
        return Err(LeaseDenial::InvalidMac);
    }
    if now > expires_at {
        return Err(LeaseDenial::Expired);
    }
    if actions_used >= max_actions {
        return Err(LeaseDenial::ActionBudgetExhausted);
    }
    if !effect_allowed {
        return Err(LeaseDenial::EffectNotAllowed);
    }
    if !taint_source.is_trusted() && effect != EffectClass::ReadOnly {
        return Err(LeaseDenial::TaintDenied);
    }
    if effect == EffectClass::IrreversibleExternal && !human_confirmed_irreversible {
        return Err(LeaseDenial::HumanConfirmRequired);
    }
    Ok(enforcement)
}

// ============================================================================
// Ephemeral Broker
// ============================================================================

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

fn generate_ephemeral_secret() -> [u8; 32] {
    let mut seed = Vec::with_capacity(96);

    // OS CSPRNG via std::collections::hash_map::RandomState (BCryptGenRandom / getrandom).
    for salt in 0u64..4 {
        let rs = RandomState::new();
        let mut h = rs.build_hasher();
        h.write_u64(salt);
        seed.extend_from_slice(&h.finish().to_le_bytes());
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    seed.extend_from_slice(&nanos.to_le_bytes());
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    let seq = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    seed.extend_from_slice(&seq.to_le_bytes());
    let stack_addr = (&seq as *const u64 as usize) as u64;
    seed.extend_from_slice(&stack_addr.to_le_bytes());

    sha256(&seed)
}

fn canonical_lease_payload(lease: &CapabilityLease) -> String {
    let mut out = format!(
        "{}|{}|{}|{}|{}|{}|{}|",
        lease.protocol,
        lease.lease_id,
        lease.issued_at,
        lease.expires_at,
        lease.enforcement.as_str(),
        lease.taint_source.as_str(),
        lease.max_actions,
    );
    for (i, eff) in lease.allowed_effects.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(eff.as_str());
    }
    out.push('|');
    for (i, root) in lease.allowed_roots.iter().enumerate() {
        if i > 0 {
            out.push('\x1f');
        }
        out.push_str(root);
    }
    out
}

/// In-memory broker holding an ephemeral secret (never persisted to disk) and active leases.
pub struct LeaseBroker {
    secret: [u8; 32],
    next_id: u64,
    leases: Vec<CapabilityLease>,
}

impl Drop for LeaseBroker {
    fn drop(&mut self) {
        for byte in &mut self.secret {
            // SAFETY: `byte` is a valid mutable reference inside `self.secret`.
            unsafe {
                std::ptr::write_volatile(byte, 0u8);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

impl Default for LeaseBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaseBroker {
    /// Creates a new broker with a fresh in-memory 256-bit ephemeral secret.
    pub fn new() -> Self {
        Self {
            secret: generate_ephemeral_secret(),
            next_id: 1,
            leases: Vec::new(),
        }
    }

    /// Creates a broker with an explicit 256-bit secret (for deterministic testing).
    pub fn with_secret(secret: [u8; 32]) -> Self {
        Self {
            secret,
            next_id: 1,
            leases: Vec::new(),
        }
    }

    /// Issues a new HMAC-SHA256 signed `cap-lease/1` capability lease.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_lease(
        &mut self,
        now: u64,
        ttl_secs: u64,
        enforcement: EnforcementMode,
        taint_source: TaintSource,
        allowed_effects: Vec<EffectClass>,
        allowed_roots: Vec<String>,
        max_actions: u32,
    ) -> CapabilityLease {
        let lease_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let mut lease = CapabilityLease {
            protocol: CAP_LEASE_PROTOCOL,
            lease_id,
            issued_at: now,
            expires_at: now.saturating_add(ttl_secs),
            revoked: false,
            enforcement,
            taint_source,
            allowed_effects,
            allowed_roots,
            max_actions,
            actions_used: 0,
            broker_mac_hex: String::new(),
        };
        let payload = canonical_lease_payload(&lease);
        lease.broker_mac_hex = hmac_sha256_hex(&self.secret, payload.as_bytes());
        self.leases.push(lease.clone());
        lease
    }

    /// Revokes an issued lease by ID. Returns `true` if found and revoked.
    pub fn revoke_lease(&mut self, lease_id: u64) -> bool {
        if let Some(lease) = self.leases.iter_mut().find(|l| l.lease_id == lease_id) {
            lease.revoked = true;
            true
        } else {
            false
        }
    }

    /// Looks up a lease by ID (read-only).
    pub fn get_lease(&self, lease_id: u64) -> Option<&CapabilityLease> {
        self.leases.iter().find(|l| l.lease_id == lease_id)
    }

    /// Authorizes a single action against an issued lease.
    ///
    /// Increments `actions_used` on `Ok(EnforcementMode)`.
    pub fn authorize_action(
        &mut self,
        lease_id: u64,
        presented_mac: &str,
        now: u64,
        effect: EffectClass,
        human_confirmed_irreversible: bool,
    ) -> Result<EnforcementMode, LeaseDenial> {
        let Some(lease) = self.leases.iter_mut().find(|l| l.lease_id == lease_id) else {
            return Err(LeaseDenial::NotFound);
        };

        let expected_mac = hmac_sha256_hex(&self.secret, canonical_lease_payload(lease).as_bytes());
        let mac_valid = ct_eq(expected_mac.as_bytes(), presented_mac.as_bytes())
            && ct_eq(expected_mac.as_bytes(), lease.broker_mac_hex.as_bytes());
        let effect_allowed = lease.allowed_effects.contains(&effect);

        let enforcement = evaluate_lease_policy(
            lease.revoked,
            mac_valid,
            now,
            lease.expires_at,
            lease.actions_used,
            lease.max_actions,
            lease.enforcement,
            lease.taint_source,
            effect_allowed,
            effect,
            human_confirmed_irreversible,
        )?;

        lease.actions_used = lease.actions_used.saturating_add(1);
        Ok(enforcement)
    }
}

// ============================================================================
// Amazon Kani Formal Verification Proofs (4 proofs)
// ============================================================================

#[cfg(kani)]
#[allow(dead_code)]
mod kani_proofs {
    use super::{
        EffectClass, EnforcementMode, LeaseDenial, TaintSource, evaluate_lease_policy,
    };

    fn any_taint_source() -> TaintSource {
        let k: u8 = kani::any();
        kani::assume(k < 6);
        match k {
            0 => TaintSource::LocalUser,
            1 => TaintSource::Broker,
            2 => TaintSource::Voice,
            3 => TaintSource::Web,
            4 => TaintSource::Document,
            _ => TaintSource::ExternalMcp,
        }
    }

    fn any_effect_class() -> EffectClass {
        let k: u8 = kani::any();
        kani::assume(k < 5);
        match k {
            0 => EffectClass::ReadOnly,
            1 => EffectClass::ReversibleFs,
            2 => EffectClass::ReversibleRegistry,
            3 => EffectClass::ProcessControl,
            _ => EffectClass::IrreversibleExternal,
        }
    }

    fn any_enforcement() -> EnforcementMode {
        if kani::any::<bool>() {
            EnforcementMode::OsEnforcedAppContainer
        } else {
            EnforcementMode::Advisory
        }
    }

    /// Proof 1: An expired lease (`now > expires_at`) NEVER authorizes any action.
    #[kani::proof]
    fn prove_expired_lease_never_authorizes() {
        let revoked: bool = kani::any();
        let mac_valid: bool = kani::any();
        let now: u64 = kani::any();
        let expires_at: u64 = kani::any();
        kani::assume(now > expires_at);
        let actions_used: u32 = kani::any();
        let max_actions: u32 = kani::any();
        let enforcement = any_enforcement();
        let taint = any_taint_source();
        let effect_allowed: bool = kani::any();
        let effect = any_effect_class();
        let human_confirmed: bool = kani::any();

        let res = evaluate_lease_policy(
            revoked,
            mac_valid,
            now,
            expires_at,
            actions_used,
            max_actions,
            enforcement,
            taint,
            effect_allowed,
            effect,
            human_confirmed,
        );
        kani::assert(res.is_err(), "expired lease must never authorize");
    }

    /// Proof 2: A revoked lease NEVER authorizes any action.
    #[kani::proof]
    fn prove_revoked_lease_never_authorizes() {
        let mac_valid: bool = kani::any();
        let now: u64 = kani::any();
        let expires_at: u64 = kani::any();
        let actions_used: u32 = kani::any();
        let max_actions: u32 = kani::any();
        let enforcement = any_enforcement();
        let taint = any_taint_source();
        let effect_allowed: bool = kani::any();
        let effect = any_effect_class();
        let human_confirmed: bool = kani::any();

        let res = evaluate_lease_policy(
            true,
            mac_valid,
            now,
            expires_at,
            actions_used,
            max_actions,
            enforcement,
            taint,
            effect_allowed,
            effect,
            human_confirmed,
        );
        kani::assert(
            res == Err(LeaseDenial::Revoked),
            "revoked lease must always fail with Revoked",
        );
    }

    /// Proof 3: Any untrusted taint source — explicitly including `TaintSource::Voice` —
    /// NEVER passes any mutating effect (`effect != EffectClass::ReadOnly`).
    #[kani::proof]
    fn prove_untrusted_taint_including_voice_never_passes_mutating_effect() {
        let now: u64 = kani::any();
        let expires_at: u64 = kani::any();
        kani::assume(now <= expires_at);
        let actions_used: u32 = kani::any();
        let max_actions: u32 = kani::any();
        kani::assume(actions_used < max_actions);
        let enforcement = any_enforcement();
        let taint = any_taint_source();
        kani::assume(!taint.is_trusted());
        let effect = any_effect_class();
        kani::assume(effect != EffectClass::ReadOnly);
        let human_confirmed: bool = kani::any();

        let res = evaluate_lease_policy(
            false,
            true,
            now,
            expires_at,
            actions_used,
            max_actions,
            enforcement,
            taint,
            true,
            effect,
            human_confirmed,
        );
        kani::assert(
            res == Err(LeaseDenial::TaintDenied),
            "untrusted taint (including Voice) must never authorize mutating effects",
        );
    }

    /// Proof 4: `EffectClass::IrreversibleExternal` ALWAYS requires `human_confirmed_irreversible == true`.
    #[kani::proof]
    fn prove_irreversible_external_always_requires_human_confirmation() {
        let revoked: bool = kani::any();
        let mac_valid: bool = kani::any();
        let now: u64 = kani::any();
        let expires_at: u64 = kani::any();
        let actions_used: u32 = kani::any();
        let max_actions: u32 = kani::any();
        let enforcement = any_enforcement();
        let taint = any_taint_source();
        let effect_allowed: bool = kani::any();

        let res = evaluate_lease_policy(
            revoked,
            mac_valid,
            now,
            expires_at,
            actions_used,
            max_actions,
            enforcement,
            taint,
            effect_allowed,
            EffectClass::IrreversibleExternal,
            false,
        );
        kani::assert(
            res.is_err(),
            "IrreversibleExternal without human confirmation must never authorize",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_hmac_match_standard_rfc_vectors() {
        // FIPS 180-4 SHA-256("abc")
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // SHA-256("")
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn ct_eq_checks_exact_equality() {
        assert!(ct_eq(b"abcdef", b"abcdef"));
        assert!(!ct_eq(b"abcdef", b"abcdeg"));
        assert!(!ct_eq(b"abcdef", b"abcde"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn taint_trust_table_treats_voice_as_untrusted() {
        assert!(TaintSource::LocalUser.is_trusted());
        assert!(TaintSource::Broker.is_trusted());
        assert!(!TaintSource::Voice.is_trusted());
        assert!(!TaintSource::Web.is_trusted());
        assert!(!TaintSource::Document.is_trusted());
        assert!(!TaintSource::ExternalMcp.is_trusted());
    }

    #[test]
    fn broker_enforces_mac_expiry_revocation_budget_taint_and_irreversible_gate() {
        let mut broker = LeaseBroker::new();
        let lease = broker.issue_lease(
            1000,
            60,
            EnforcementMode::OsEnforcedAppContainer,
            TaintSource::LocalUser,
            vec![
                EffectClass::ReadOnly,
                EffectClass::ReversibleFs,
                EffectClass::IrreversibleExternal,
            ],
            vec![r"D:\Workspace".into()],
            2,
        );
        assert_eq!(lease.protocol, "cap-lease/1");
        assert_eq!(lease.broker_mac_hex.len(), 64);

        // Wrong MAC denied
        assert_eq!(
            broker.authorize_action(lease.lease_id, "0000", 1010, EffectClass::ReadOnly, false),
            Err(LeaseDenial::InvalidMac)
        );

        // Expired denied
        assert_eq!(
            broker.authorize_action(
                lease.lease_id,
                &lease.broker_mac_hex,
                1061,
                EffectClass::ReadOnly,
                false
            ),
            Err(LeaseDenial::Expired)
        );

        // Unallowed effect denied
        assert_eq!(
            broker.authorize_action(
                lease.lease_id,
                &lease.broker_mac_hex,
                1010,
                EffectClass::ProcessControl,
                false
            ),
            Err(LeaseDenial::EffectNotAllowed)
        );

        // Irreversible without human confirmation denied (does not consume action budget)
        assert_eq!(
            broker.authorize_action(
                lease.lease_id,
                &lease.broker_mac_hex,
                1010,
                EffectClass::IrreversibleExternal,
                false
            ),
            Err(LeaseDenial::HumanConfirmRequired)
        );

        // Action 1: ReversibleFs allowed
        assert_eq!(
            broker.authorize_action(
                lease.lease_id,
                &lease.broker_mac_hex,
                1010,
                EffectClass::ReversibleFs,
                false
            ),
            Ok(EnforcementMode::OsEnforcedAppContainer)
        );

        // Action 2: IrreversibleExternal with human confirmation allowed
        assert_eq!(
            broker.authorize_action(
                lease.lease_id,
                &lease.broker_mac_hex,
                1020,
                EffectClass::IrreversibleExternal,
                true
            ),
            Ok(EnforcementMode::OsEnforcedAppContainer)
        );

        // Action 3: budget exhausted
        assert_eq!(
            broker.authorize_action(
                lease.lease_id,
                &lease.broker_mac_hex,
                1025,
                EffectClass::ReadOnly,
                false
            ),
            Err(LeaseDenial::ActionBudgetExhausted)
        );

        // Revocation overrides everything
        assert!(broker.revoke_lease(lease.lease_id));
        assert_eq!(
            broker.authorize_action(
                lease.lease_id,
                &lease.broker_mac_hex,
                1025,
                EffectClass::ReadOnly,
                false
            ),
            Err(LeaseDenial::Revoked)
        );
    }

    #[test]
    fn camel_red_line_blocks_voice_and_untrusted_mutations() {
        let mut broker = LeaseBroker::new();
        for taint in [
            TaintSource::Voice,
            TaintSource::Web,
            TaintSource::Document,
            TaintSource::ExternalMcp,
        ] {
            let lease = broker.issue_lease(
                500,
                300,
                EnforcementMode::OsEnforcedAppContainer,
                taint,
                vec![
                    EffectClass::ReadOnly,
                    EffectClass::ReversibleFs,
                    EffectClass::ReversibleRegistry,
                    EffectClass::ProcessControl,
                    EffectClass::IrreversibleExternal,
                ],
                vec![],
                10,
            );
            // ReadOnly is permitted
            assert_eq!(
                broker.authorize_action(
                    lease.lease_id,
                    &lease.broker_mac_hex,
                    501,
                    EffectClass::ReadOnly,
                    false
                ),
                Ok(EnforcementMode::OsEnforcedAppContainer)
            );
            // Every mutating effect is blocked even with human_confirmed_irreversible = true
            for eff in [
                EffectClass::ReversibleFs,
                EffectClass::ReversibleRegistry,
                EffectClass::ProcessControl,
                EffectClass::IrreversibleExternal,
            ] {
                assert_eq!(
                    broker.authorize_action(lease.lease_id, &lease.broker_mac_hex, 502, eff, true),
                    Err(LeaseDenial::TaintDenied),
                    "taint {:?} must be denied for {:?}",
                    taint,
                    eff
                );
            }
        }
    }
}
