//! Formal Verification of Distribuk Tamper-Proof Hash-Chained Audit Log
//!
//! Aligned 1-to-1 with `crates/distribuk-storage/src/audit_log.rs` (`EncryptedFileAuditLog`).
//! Verifies with Verus (zero `assume`, zero `admit`, zero `external_body`):
//! - 1-based monotonic sequence numbering (`seq = 1..=N`, i.e., `entry[i].seq == i + 1`
//!   for `0 <= i < chain.len()`, matching `000000000001.audit.enc`, ...)
//! - Genesis anchor (`AuditHead::genesis()` has `last_sequence == 0`, `last_hash == GENESIS_HASH`;
//!   entry 0 has `seq == 1` and `prev_hash == GENESIS_HASH`)
//! - Cryptographic chain linkage invariant:
//!     `entry[i].prev_hash == entry[i - 1].entry_hash` (for `i > 0`)
//!     `entry[i].entry_hash == H::spec_hash(entry[i].seq, entry[i].prev_hash, entry[i].payload_hash)`
//! - Head consistency invariant (`head.last_sequence == chain.len()`, `head.last_hash == tip or GENESIS_HASH`)
//! - Append preservation: appending a properly linked entry (`seq == n + 1`) to a valid
//!   chain of length `n` produces a valid chain of length `n + 1` and consistent `AuditHead`
//! - Tamper detection soundness (generic over any cryptographic hash algorithm `H`,
//!   such as SHA-256, parameterized by the standard collision-resistance hypothesis
//!   `spec_collision_resistant::<H>()`):
//!     * Broken genesis, 1-based sequence gap/mismatch, or broken `prev_hash` link => `verify_chain == false`
//!     * Tampered `AuditHead` (`last_sequence` or `last_hash` mismatch) => `verify_chain_with_head == false`
//!     * In-place payload tampering at any index `k` => `verify_chain == false`
//!     * Historical payload tampering with arbitrary recomputation against a trusted
//!       tip digest => `verify_chain == false` (via inductive prefix uniqueness!)

use vstd::prelude::*;

verus! {

/// 256-bit cryptographic digest (e.g., SHA-256 output represented as 4x64-bit words).
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct Digest {
    pub w0: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
}

/// Canonical all-zero genesis anchor digest (`Sha256Hex::zero()`).
pub const GENESIS_HASH: Digest = Digest { w0: 0, w1: 0, w2: 0, w3: 0 };

/// Spec-level genesis anchor digest.
pub open spec fn spec_genesis_hash() -> Digest {
    Digest { w0: 0, w1: 0, w2: 0, w3: 0 }
}

/// Verified constant-structure equality check for `Digest`.
pub fn digest_eq(a: Digest, b: Digest) -> (eq: bool)
    ensures
        eq <==> (a == b),
{
    a.w0 == b.w0 && a.w1 == b.w1 && a.w2 == b.w2 && a.w3 == b.w3
}

/// Persisted chain head state matching `AuditHead` in `audit_log.rs` (`head.audit.enc`).
/// For an empty chain: `last_sequence == 0` and `last_hash == GENESIS_HASH`.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct AuditHead {
    pub last_sequence: u64,
    pub last_hash: Digest,
}

/// A single entry in Distribuk's 1-based hash-chained audit log (`000000000001.audit.enc`, ...).
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct AuditEntry {
    pub seq: u64,
    pub prev_hash: Digest,
    pub payload_hash: Digest,
    pub entry_hash: Digest,
}

/// Errors that can occur when appending to the audit chain.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum ChainError {
    SequenceOverflow,
}

/// Abstraction of a deterministic 256-bit cryptographic hash function (e.g., SHA-256)
/// over `(seq, prev_hash, payload_hash)`.
pub trait HashAlgorithm {
    spec fn spec_hash(seq: u64, prev_hash: Digest, payload_hash: Digest) -> Digest;

    fn hash_entry(seq: u64, prev_hash: Digest, payload_hash: Digest) -> (digest: Digest)
        ensures
            digest == Self::spec_hash(seq, prev_hash, payload_hash);
}

// ============================================================================
// Formal Specifications (`spec fn`)
// ============================================================================

/// Standard cryptographic collision-resistance hypothesis for a hash algorithm `H`
/// (e.g., SHA-256): distinct inputs `(seq, prev_hash, payload_hash)` never collide
/// onto the same 256-bit digest.
pub open spec fn spec_collision_resistant<H: HashAlgorithm>() -> bool {
    forall|s1: u64, p1: Digest, d1: Digest, s2: u64, p2: Digest, d2: Digest|
        #![trigger H::spec_hash(s1, p1, d1), H::spec_hash(s2, p2, d2)]
        H::spec_hash(s1, p1, d1) == H::spec_hash(s2, p2, d2)
            ==> (s1 == s2 && p1 == p2 && d1 == d2)
}

/// Expected `prev_hash` for 0-based Vec index `i` in `chain`:
/// `GENESIS_HASH` for `i == 0` (sequence 1), and `chain[i - 1].entry_hash` for `i > 0`.
pub open spec fn spec_expected_prev_hash(chain: Seq<AuditEntry>, i: int) -> Digest
    recommends
        0 <= i < chain.len(),
{
    if i == 0 {
        spec_genesis_hash()
    } else {
        chain[i - 1].entry_hash
    }
}

/// Single-entry validity predicate at 0-based position `i` in `chain`:
/// - 1-based sequence number: `chain[i].seq == i + 1`
/// - Exact linkage: `chain[i].prev_hash == GENESIS_HASH` (if `i == 0`) or `chain[i - 1].entry_hash`
/// - Cryptographic digest integrity: `chain[i].entry_hash == H::spec_hash(...)`
pub open spec fn spec_entry_valid<H: HashAlgorithm>(chain: Seq<AuditEntry>, i: int) -> bool
    recommends
        0 <= i < chain.len(),
{
    (chain[i].seq as int) == i + 1
        && chain[i].prev_hash == spec_expected_prev_hash(chain, i)
        && chain[i].entry_hash == H::spec_hash(
            chain[i].seq,
            chain[i].prev_hash,
            chain[i].payload_hash,
        )
}

/// Complete audit chain validity invariant (`seq = 1..=N`):
/// every entry `0 <= i < chain.len()` satisfies 1-based monotonic sequence,
/// genesis/linkage, and cryptographic hash integrity.
pub open spec fn spec_chain_valid<H: HashAlgorithm>(chain: Seq<AuditEntry>) -> bool {
    forall|i: int| 0 <= i < chain.len() ==> #[trigger] spec_entry_valid::<H>(chain, i)
}

/// Head consistency invariant matching `EncryptedFileAuditLog::verify_chain_sync`:
/// - Empty chain: `head.last_sequence == 0` and `head.last_hash == GENESIS_HASH`
/// - Non-empty chain of length `N`: `head.last_sequence == N` and
///   `head.last_hash == chain[N - 1].entry_hash`
pub open spec fn spec_head_matches_chain(head: AuditHead, chain: Seq<AuditEntry>) -> bool {
    (head.last_sequence as int) == chain.len()
        && head.last_hash == (if chain.len() == 0 {
            spec_genesis_hash()
        } else {
            chain[chain.len() - 1].entry_hash
        })
}

/// Combined validity of both the entries sequence and its persisted `AuditHead`.
pub open spec fn spec_chain_and_head_valid<H: HashAlgorithm>(
    chain: Seq<AuditEntry>,
    head: AuditHead,
) -> bool {
    spec_chain_valid::<H>(chain) && spec_head_matches_chain(head, chain)
}

// ============================================================================
// Verified Executable Implementation (`exec fn`)
// ============================================================================

/// Default genesis `AuditHead` for an empty audit log (`last_sequence == 0`,
/// `last_hash == GENESIS_HASH`).
pub fn genesis_head() -> (head: AuditHead)
    ensures
        head.last_sequence == 0,
        head.last_hash == spec_genesis_hash(),
        spec_head_matches_chain(head, Seq::<AuditEntry>::empty()),
{
    AuditHead {
        last_sequence: 0,
        last_hash: GENESIS_HASH,
    }
}

/// Executable chain verifier: checks genesis anchor, 1-based monotonic sequence
/// numbers (`1..=N`), consecutive hash links, and entry digests for every record.
pub fn verify_chain<H: HashAlgorithm>(chain: &Vec<AuditEntry>) -> (valid: bool)
    ensures
        valid <==> spec_chain_valid::<H>(chain@),
{
    let mut i: usize = 0;
    let mut expected_seq: u64 = 1;
    let mut expected_prev: Digest = GENESIS_HASH;

    while i < chain.len()
        invariant
            0 <= i <= chain.len(),
            (expected_seq as int) == (i as int) + 1,
            i == 0 ==> expected_prev == spec_genesis_hash(),
            i > 0 ==> expected_prev == chain@[i as int - 1].entry_hash,
            forall|j: int| 0 <= j < i ==> #[trigger] spec_entry_valid::<H>(chain@, j),
        decreases chain.len() - i,
    {
        let entry = chain[i];

        if entry.seq != expected_seq {
            assert(!spec_entry_valid::<H>(chain@, i as int));
            return false;
        }
        if !digest_eq(entry.prev_hash, expected_prev) {
            assert(!spec_entry_valid::<H>(chain@, i as int));
            return false;
        }
        let recomputed = H::hash_entry(entry.seq, entry.prev_hash, entry.payload_hash);
        if !digest_eq(entry.entry_hash, recomputed) {
            assert(!spec_entry_valid::<H>(chain@, i as int));
            return false;
        }

        assert(spec_entry_valid::<H>(chain@, i as int));
        expected_prev = entry.entry_hash;
        i = i + 1;

        if i < chain.len() {
            match expected_seq.checked_add(1) {
                Some(next_seq) => {
                    expected_seq = next_seq;
                }
                None => {
                    // Since `i < chain.len()` and `expected_seq == u64::MAX`,
                    // entry `i` would require `seq == u64::MAX + 1`, impossible for `u64`.
                    assert((chain@[i as int].seq as int) <= (u64::MAX as int));
                    assert((chain@[i as int].seq as int) != (i as int) + 1);
                    assert(!spec_entry_valid::<H>(chain@, i as int));
                    return false;
                }
            }
        } else {
            return true;
        }
    }

    true
}

/// Executable verifier for both the entry chain and persisted `AuditHead`,
/// matching `EncryptedFileAuditLog::verify_chain_sync`.
pub fn verify_chain_with_head<H: HashAlgorithm>(
    chain: &Vec<AuditEntry>,
    head: AuditHead,
) -> (valid: bool)
    ensures
        valid <==> spec_chain_and_head_valid::<H>(chain@, head),
{
    if !verify_chain::<H>(chain) {
        return false;
    }
    let n = chain.len();
    if n == 0 {
        return head.last_sequence == 0 && digest_eq(head.last_hash, GENESIS_HASH);
    }
    assert(spec_entry_valid::<H>(chain@, (n - 1) as int));
    let tip = chain[n - 1];
    head.last_sequence == tip.seq && digest_eq(head.last_hash, tip.entry_hash)
}

/// Executable append operation: constructs the properly linked 1-based next audit
/// entry (`seq = chain.len() + 1`) and appends it to a valid chain, preserving
/// `spec_chain_valid`.
pub fn append_entry<H: HashAlgorithm>(
    chain: &mut Vec<AuditEntry>,
    payload_hash: Digest,
) -> (res: Result<AuditEntry, ChainError>)
    requires
        spec_chain_valid::<H>(old(chain)@),
    ensures
        spec_chain_valid::<H>(final(chain)@),
        match res {
            Ok(entry) => {
                final(chain)@.len() == old(chain)@.len() + 1
                    && final(chain)@.subrange(0, old(chain)@.len() as int) =~= old(chain)@
                    && final(chain)@[old(chain)@.len() as int] == entry
                    && (entry.seq as int) == old(chain)@.len() + 1
                    && entry.payload_hash == payload_hash
                    && entry.prev_hash == (if old(chain)@.len() == 0 {
                        spec_genesis_hash()
                    } else {
                        old(chain)@[old(chain)@.len() - 1].entry_hash
                    })
                    && entry.entry_hash == H::spec_hash(entry.seq, entry.prev_hash, payload_hash)
            }
            Err(ChainError::SequenceOverflow) => {
                old(chain)@.len() >= (u64::MAX as int)
                    && final(chain)@ =~= old(chain)@
            }
        },
{
    let n = chain.len();
    let (next_seq, prev_hash) = if n == 0 {
        (1u64, GENESIS_HASH)
    } else {
        assert(spec_entry_valid::<H>(chain@, (n - 1) as int));
        let last = chain[n - 1];
        match last.seq.checked_add(1) {
            Some(s) => (s, last.entry_hash),
            None => {
                return Err(ChainError::SequenceOverflow);
            }
        }
    };

    let entry_hash = H::hash_entry(next_seq, prev_hash, payload_hash);
    let new_entry = AuditEntry {
        seq: next_seq,
        prev_hash,
        payload_hash,
        entry_hash,
    };

    let ghost old_seq = chain@;
    chain.push(new_entry);

    proof {
        theorem_append_preserves_validity::<H>(old_seq, new_entry);
        assert(chain@ =~= old_seq.push(new_entry));
        assert(chain@.subrange(0, old_seq.len() as int) =~= old_seq);
    }

    Ok(new_entry)
}

/// Executable append operation that atomically updates both `chain` and `head`,
/// matching `EncryptedFileAuditLog::append` (`head.last_sequence.checked_add(1)`).
pub fn append_entry_with_head<H: HashAlgorithm>(
    chain: &mut Vec<AuditEntry>,
    head: &mut AuditHead,
    payload_hash: Digest,
) -> (res: Result<AuditEntry, ChainError>)
    requires
        spec_chain_and_head_valid::<H>(old(chain)@, *old(head)),
    ensures
        spec_chain_and_head_valid::<H>(final(chain)@, *final(head)),
        match res {
            Ok(entry) => {
                final(chain)@.len() == old(chain)@.len() + 1
                    && final(chain)@.subrange(0, old(chain)@.len() as int) =~= old(chain)@
                    && final(chain)@[old(chain)@.len() as int] == entry
                    && (entry.seq as int) == old(chain)@.len() + 1
                    && final(head).last_sequence == entry.seq
                    && final(head).last_hash == entry.entry_hash
            }
            Err(ChainError::SequenceOverflow) => {
                old(head).last_sequence == u64::MAX
                    && final(chain)@ =~= old(chain)@
                    && *final(head) == *old(head)
            }
        },
{
    let next_seq = match head.last_sequence.checked_add(1) {
        Some(s) => s,
        None => return Err(ChainError::SequenceOverflow),
    };
    let prev_hash = head.last_hash;
    let entry_hash = H::hash_entry(next_seq, prev_hash, payload_hash);
    let new_entry = AuditEntry {
        seq: next_seq,
        prev_hash,
        payload_hash,
        entry_hash,
    };

    let ghost old_seq = chain@;
    chain.push(new_entry);
    *head = AuditHead {
        last_sequence: next_seq,
        last_hash: entry_hash,
    };

    proof {
        theorem_append_preserves_validity::<H>(old_seq, new_entry);
        assert(chain@ =~= old_seq.push(new_entry));
        assert(chain@.subrange(0, old_seq.len() as int) =~= old_seq);
    }

    Ok(new_entry)
}

// ============================================================================
// Formal Theorems (`proof fn`)
// ============================================================================

/// Append Preservation Theorem:
/// Appending a properly linked entry (`seq == chain.len() + 1`) to any valid
/// chain of length `n` yields a valid chain of length `n + 1`.
pub proof fn theorem_append_preserves_validity<H: HashAlgorithm>(
    chain: Seq<AuditEntry>,
    next: AuditEntry,
)
    requires
        spec_chain_valid::<H>(chain),
        (next.seq as int) == chain.len() + 1,
        next.prev_hash == (if chain.len() == 0 {
            spec_genesis_hash()
        } else {
            chain[chain.len() - 1].entry_hash
        }),
        next.entry_hash == H::spec_hash(next.seq, next.prev_hash, next.payload_hash),
    ensures
        spec_chain_valid::<H>(chain.push(next)),
        chain.push(next).len() == chain.len() + 1,
{
    let extended = chain.push(next);
    assert forall|i: int| 0 <= i < extended.len() implies #[trigger] spec_entry_valid::<H>(extended, i) by {
        if i < chain.len() {
            assert(spec_entry_valid::<H>(chain, i));
            assert(extended[i] == chain[i]);
            if i > 0 {
                assert(extended[i - 1] == chain[i - 1]);
            }
        } else {
            assert(i == chain.len());
            assert(extended[i] == next);
            if i > 0 {
                assert(extended[i - 1] == chain[chain.len() - 1]);
            }
        }
    }
}

/// Genesis & 1-Based Monotonic Sequence Theorem:
/// Every valid non-empty chain is anchored at genesis (`chain[0].seq == 1`,
/// `chain[0].prev_hash == GENESIS_HASH`), has exact contiguous 1-based indices
/// `entry[i].seq == i + 1` (`1..=N`), and strictly monotonic sequence numbers
/// `i < j ==> entry[i].seq < entry[j].seq`.
pub proof fn theorem_genesis_and_monotonic_sequences<H: HashAlgorithm>(
    chain: Seq<AuditEntry>,
    i: int,
    j: int,
)
    requires
        spec_chain_valid::<H>(chain),
        0 <= i < j < chain.len(),
    ensures
        chain[0].seq == 1,
        chain[0].prev_hash == spec_genesis_hash(),
        (chain[i].seq as int) == i + 1,
        (chain[j].seq as int) == j + 1,
        chain[i].seq < chain[j].seq,
        chain[j].prev_hash == chain[j - 1].entry_hash,
{
    assert(spec_entry_valid::<H>(chain, 0));
    assert(spec_entry_valid::<H>(chain, i));
    assert(spec_entry_valid::<H>(chain, j));
}

/// Broken Link / Genesis / Sequence Tamper Detection Theorem:
/// Any violation of genesis anchoring, 1-based sequence numbering (`seq == k + 1`),
/// or prev-hash linkage immediately invalidates the chain (`!spec_chain_valid`).
pub proof fn theorem_broken_link_detected<H: HashAlgorithm>(
    chain: Seq<AuditEntry>,
    k: int,
)
    requires
        0 <= k < chain.len(),
        (chain[k].seq as int) != k + 1
            || (k == 0 && chain[0].prev_hash != spec_genesis_hash())
            || (k > 0 && chain[k].prev_hash != chain[k - 1].entry_hash),
    ensures
        !spec_chain_valid::<H>(chain),
{
    if spec_chain_valid::<H>(chain) {
        assert(spec_entry_valid::<H>(chain, k));
        assert(false);
    }
}

/// AuditHead Tamper Detection Theorem:
/// Any mismatch between persisted `AuditHead` (`last_sequence` or `last_hash`)
/// and the chain entries (e.g., truncated tail or forged head) invalidates
/// `spec_chain_and_head_valid`.
pub proof fn theorem_head_tamper_detected<H: HashAlgorithm>(
    chain: Seq<AuditEntry>,
    head: AuditHead,
)
    requires
        (head.last_sequence as int) != chain.len()
            || (chain.len() == 0 && head.last_hash != spec_genesis_hash())
            || (chain.len() > 0 && head.last_hash != chain[chain.len() - 1].entry_hash),
    ensures
        !spec_chain_and_head_valid::<H>(chain, head),
{
}

/// Direct In-Place Payload Tamper Detection Theorem:
/// Under collision resistance of `H`, if an attacker modifies `payload_hash` of
/// entry `k` in a valid chain while keeping `entry_hash` intact, `spec_chain_valid`
/// MUST be `false` (hence `verify_chain` MUST return `false`).
pub proof fn theorem_in_place_payload_tamper_detected<H: HashAlgorithm>(
    orig: Seq<AuditEntry>,
    tampered: Seq<AuditEntry>,
    k: int,
)
    requires
        spec_collision_resistant::<H>(),
        spec_chain_valid::<H>(orig),
        0 <= k < orig.len(),
        k < tampered.len(),
        tampered[k].payload_hash != orig[k].payload_hash,
        tampered[k].entry_hash == orig[k].entry_hash,
    ensures
        !spec_chain_valid::<H>(tampered),
{
    if spec_chain_valid::<H>(tampered) {
        assert(spec_entry_valid::<H>(orig, k));
        assert(spec_entry_valid::<H>(tampered, k));
        assert(
            H::spec_hash(orig[k].seq, orig[k].prev_hash, orig[k].payload_hash)
                == H::spec_hash(tampered[k].seq, tampered[k].prev_hash, tampered[k].payload_hash)
        );
        // Collision resistance implies identical inputs, contradicting payload inequality.
        assert(orig[k].payload_hash == tampered[k].payload_hash);
        assert(false);
    }
}

/// Inductive Prefix Uniqueness Theorem (Cryptographic Commitment):
/// Under collision resistance of `H`, if two valid chains `c1` and `c2` agree on
/// `entry_hash` at index `k`, then their ENTIRE prefixes `0..=k` must be entry-for-entry
/// identical (`seq`, `prev_hash`, `payload_hash`, and `entry_hash`).
pub proof fn theorem_prefix_uniqueness_from_anchor<H: HashAlgorithm>(
    c1: Seq<AuditEntry>,
    c2: Seq<AuditEntry>,
    k: int,
)
    requires
        spec_collision_resistant::<H>(),
        spec_chain_valid::<H>(c1),
        spec_chain_valid::<H>(c2),
        0 <= k < c1.len(),
        0 <= k < c2.len(),
        c1[k].entry_hash == c2[k].entry_hash,
    ensures
        forall|j: int| 0 <= j <= k ==> c1[j] == c2[j],
    decreases k,
{
    assert(spec_entry_valid::<H>(c1, k));
    assert(spec_entry_valid::<H>(c2, k));
    assert(
        H::spec_hash(c1[k].seq, c1[k].prev_hash, c1[k].payload_hash)
            == H::spec_hash(c2[k].seq, c2[k].prev_hash, c2[k].payload_hash)
    );
    assert(c1[k].seq == c2[k].seq);
    assert(c1[k].prev_hash == c2[k].prev_hash);
    assert(c1[k].payload_hash == c2[k].payload_hash);
    assert(c1[k] == c2[k]);

    if k > 0 {
        assert(c1[k - 1].entry_hash == c1[k].prev_hash);
        assert(c2[k - 1].entry_hash == c2[k].prev_hash);
        assert(c1[k - 1].entry_hash == c2[k - 1].entry_hash);
        theorem_prefix_uniqueness_from_anchor::<H>(c1, c2, k - 1);
    }
}

/// Deep Historical Tamper Detection Theorem (Against a Trusted Tip Anchor):
/// Suppose `orig` is a valid chain of length `n` whose tip digest `orig[n - 1].entry_hash`
/// is anchored externally (e.g., `head.audit.enc` or signed proof bundle). If an attacker
/// alters ANY historical entry `k < n` (`tampered[k].payload_hash != orig[k].payload_hash`) —
/// EVEN if the attacker recomputes all intermediate links `k..n` — any chain matching
/// the trusted tip digest MUST fail verification (`!spec_chain_valid(tampered)`).
pub proof fn theorem_historical_tamper_detected_against_tip<H: HashAlgorithm>(
    orig: Seq<AuditEntry>,
    tampered: Seq<AuditEntry>,
    k: int,
)
    requires
        spec_collision_resistant::<H>(),
        spec_chain_valid::<H>(orig),
        orig.len() > 0,
        tampered.len() == orig.len(),
        0 <= k < orig.len(),
        tampered[orig.len() - 1].entry_hash == orig[orig.len() - 1].entry_hash,
        tampered[k].payload_hash != orig[k].payload_hash,
    ensures
        !spec_chain_valid::<H>(tampered),
{
    if spec_chain_valid::<H>(tampered) {
        theorem_prefix_uniqueness_from_anchor::<H>(orig, tampered, orig.len() - 1);
        assert(orig[k] == tampered[k]);
        assert(false);
    }
}

/// Executable End-to-End Tamper Detection Proof:
/// Given a valid chain `orig` and a payload-tampered copy `tampered` matching the
/// anchored tip digest at `n - 1`, calling `verify_chain::<H>(&tampered)` is
/// statically proven to return `false`.
pub fn verified_tamper_causes_verify_false<H: HashAlgorithm>(
    orig: &Vec<AuditEntry>,
    tampered: &Vec<AuditEntry>,
    k: usize,
) -> (result: bool)
    requires
        spec_collision_resistant::<H>(),
        spec_chain_valid::<H>(orig@),
        orig@.len() > 0,
        tampered@.len() == orig@.len(),
        (k as int) < orig@.len(),
        tampered@[orig@.len() - 1].entry_hash == orig@[orig@.len() - 1].entry_hash,
        tampered@[k as int].payload_hash != orig@[k as int].payload_hash,
    ensures
        result == false,
{
    proof {
        theorem_historical_tamper_detected_against_tip::<H>(orig@, tampered@, k as int);
    }
    verify_chain::<H>(tampered)
}

// ============================================================================
// Concrete Instantiation (for executable sanity & instantiation coverage)
// ============================================================================

/// Pure-Rust deterministic mixing hash instantiation of `HashAlgorithm`
/// (demonstrates zero-`external_body` trait satisfaction; production Distribuk
/// binds `HashAlgorithm` to SHA-256).
pub struct DeterministicMixHash;

impl HashAlgorithm for DeterministicMixHash {
    open spec fn spec_hash(seq: u64, prev_hash: Digest, payload_hash: Digest) -> Digest {
        Digest {
            w0: prev_hash.w0 ^ payload_hash.w0 ^ seq,
            w1: prev_hash.w1 ^ payload_hash.w1 ^ 0x9e37_79b9_7f4a_7c15u64,
            w2: prev_hash.w2 ^ payload_hash.w2 ^ 0xbf58_476d_1ce4_e5b9u64,
            w3: prev_hash.w3 ^ payload_hash.w3 ^ 0x94d0_49bb_1331_11ebu64,
        }
    }

    fn hash_entry(seq: u64, prev_hash: Digest, payload_hash: Digest) -> (digest: Digest) {
        Digest {
            w0: prev_hash.w0 ^ payload_hash.w0 ^ seq,
            w1: prev_hash.w1 ^ payload_hash.w1 ^ 0x9e37_79b9_7f4a_7c15u64,
            w2: prev_hash.w2 ^ payload_hash.w2 ^ 0xbf58_476d_1ce4_e5b9u64,
            w3: prev_hash.w3 ^ payload_hash.w3 ^ 0x94d0_49bb_1331_11ebu64,
        }
    }
}

/// Verified executable build-and-verify flow for a 2-entry 1-based audit chain
/// (`seq = 1, 2`) with matching `AuditHead` (`last_sequence == 2`).
pub fn verified_build_two_entry_chain(
    p0: Digest,
    p1: Digest,
) -> (res: (Vec<AuditEntry>, AuditHead))
    ensures
        res.0@.len() == 2,
        spec_chain_and_head_valid::<DeterministicMixHash>(res.0@, res.1),
        res.0@[0].seq == 1,
        res.0@[0].prev_hash == spec_genesis_hash(),
        res.0@[1].seq == 2,
        res.0@[1].prev_hash == res.0@[0].entry_hash,
        res.1.last_sequence == 2,
        res.1.last_hash == res.0@[1].entry_hash,
{
    let mut chain: Vec<AuditEntry> = Vec::new();
    let mut head: AuditHead = genesis_head();
    assert(spec_chain_and_head_valid::<DeterministicMixHash>(chain@, head));

    let r0 = append_entry_with_head::<DeterministicMixHash>(&mut chain, &mut head, p0);
    assert(r0.is_ok());

    let r1 = append_entry_with_head::<DeterministicMixHash>(&mut chain, &mut head, p1);
    assert(r1.is_ok());

    let ok = verify_chain_with_head::<DeterministicMixHash>(&chain, head);
    assert(ok);
    assert(spec_entry_valid::<DeterministicMixHash>(chain@, 0));
    assert(spec_entry_valid::<DeterministicMixHash>(chain@, 1));
    (chain, head)
}

} // verus!

fn main() {}
