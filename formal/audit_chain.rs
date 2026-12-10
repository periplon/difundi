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
// Segmented Hot/Cold Checkpointed Audit Log (S3/Tigris Archival Proofs)
// ============================================================================

/// Sealed metadata checkpoint summarizing a contiguous archived cold segment
/// covering 1-based sequence numbers `first_seq..=last_seq`.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct AuditCheckpoint {
    pub first_seq: u64,
    pub last_seq: u64,
    pub first_prev_hash: Digest,
    pub last_hash: Digest,
}

pub type CheckpointList = Seq<AuditCheckpoint>;
pub type HotSuffix = Seq<AuditEntry>;

/// Tip digest of a full chain (`GENESIS_HASH` if empty, else last entry's `entry_hash`).
pub open spec fn spec_chain_tip_hash(chain: Seq<AuditEntry>) -> Digest {
    if chain.len() == 0 {
        spec_genesis_hash()
    } else {
        chain[chain.len() - 1].entry_hash
    }
}

/// Last archived sequence number (`0` when no checkpoints exist yet).
pub open spec fn spec_archived_tip_seq(checkpoints: CheckpointList) -> u64 {
    if checkpoints.len() == 0 {
        0u64
    } else {
        checkpoints[checkpoints.len() - 1].last_seq
    }
}

/// Last archived chain digest (`GENESIS_HASH` when no checkpoints exist yet).
pub open spec fn spec_archived_tip_hash(checkpoints: CheckpointList) -> Digest {
    if checkpoints.len() == 0 {
        spec_genesis_hash()
    } else {
        checkpoints[checkpoints.len() - 1].last_hash
    }
}

/// Per-index checkpoint contiguity & genesis-anchoring predicate.
/// Named per-index predicate trigger avoids Z3 `i - 1` matching loops.
pub open spec fn spec_checkpoint_valid_at(checkpoints: CheckpointList, i: int) -> bool
    recommends
        0 <= i < checkpoints.len(),
{
    let cp = checkpoints[i];
    cp.first_seq <= cp.last_seq
        && (if i == 0 {
            cp.first_seq == 1u64
                && cp.first_prev_hash == spec_genesis_hash()
        } else {
            (cp.first_seq as int) == (checkpoints[i - 1].last_seq as int) + 1
                && cp.first_prev_hash == checkpoints[i - 1].last_hash
        })
}

/// Contiguous 1-based checkpoint chain invariant starting from genesis.
pub open spec fn spec_checkpoints_valid(checkpoints: CheckpointList) -> bool {
    forall|i: int| 0 <= i < checkpoints.len() ==> #[trigger] spec_checkpoint_valid_at(checkpoints, i)
}

/// Expected `prev_hash` at 0-based index `i` inside an anchored segment.
pub open spec fn spec_segment_expected_prev_hash(
    seg: Seq<AuditEntry>,
    anchor_prev_hash: Digest,
    i: int,
) -> Digest
    recommends
        0 <= i < seg.len(),
{
    if i == 0 {
        anchor_prev_hash
    } else {
        seg[i - 1].entry_hash
    }
}

/// Single-entry validity at 0-based offset `i` inside a segment anchored at
/// `(start_seq, anchor_prev_hash)`.
pub open spec fn spec_segment_entry_valid<H: HashAlgorithm>(
    seg: Seq<AuditEntry>,
    start_seq: int,
    anchor_prev_hash: Digest,
    i: int,
) -> bool
    recommends
        0 <= i < seg.len(),
{
    (seg[i].seq as int) == start_seq + i
        && seg[i].prev_hash == spec_segment_expected_prev_hash(seg, anchor_prev_hash, i)
        && seg[i].entry_hash == H::spec_hash(
            seg[i].seq,
            seg[i].prev_hash,
            seg[i].payload_hash,
        )
}

/// Contiguous validity of a segment `seg` anchored at `(start_seq, anchor_prev_hash)`.
pub open spec fn spec_segment_valid<H: HashAlgorithm>(
    seg: Seq<AuditEntry>,
    start_seq: int,
    anchor_prev_hash: Digest,
) -> bool {
    forall|i: int|
        0 <= i < seg.len() ==> #[trigger] spec_segment_entry_valid::<H>(
            seg,
            start_seq,
            anchor_prev_hash,
            i,
        )
}

/// Archived cold segment validity against its checkpoint `cp`:
/// non-empty, exact length `last_seq - first_seq + 1`, anchored at `(first_seq, first_prev_hash)`,
/// and terminating at `(last_seq, last_hash)`.
pub open spec fn spec_checkpoint_matches_segment<H: HashAlgorithm>(
    cp: AuditCheckpoint,
    seg_entries: Seq<AuditEntry>,
) -> bool {
    cp.first_seq <= cp.last_seq
        && seg_entries.len() == (cp.last_seq as int) - (cp.first_seq as int) + 1
        && spec_segment_valid::<H>(seg_entries, cp.first_seq as int, cp.first_prev_hash)
        && seg_entries[seg_entries.len() - 1].seq == cp.last_seq
        && seg_entries[seg_entries.len() - 1].entry_hash == cp.last_hash
}

/// Every archived segment `segments[i]` matches its corresponding checkpoint `checkpoints[i]`.
pub open spec fn spec_all_segments_match_checkpoints<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    segments: Seq<Seq<AuditEntry>>,
) -> bool {
    segments.len() == checkpoints.len()
        && forall|i: int|
            0 <= i < checkpoints.len() ==> #[trigger] spec_checkpoint_matches_segment::<H>(
                checkpoints[i],
                segments[i],
            )
}

/// Hot suffix validity anchored at `(archived_tip_seq + 1, archived_tip_hash)`
/// and consistent with persisted `AuditHead` (handles empty checkpoints and/or empty hot suffix).
pub open spec fn spec_hot_suffix_valid<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    hot: HotSuffix,
    head: AuditHead,
) -> bool {
    let tip_seq: int = spec_archived_tip_seq(checkpoints) as int;
    let tip_hash: Digest = spec_archived_tip_hash(checkpoints);
    spec_segment_valid::<H>(hot, tip_seq + 1, tip_hash)
        && (head.last_sequence as int) == tip_seq + hot.len()
        && head.last_hash == (if hot.len() == 0 {
            tip_hash
        } else {
            hot[hot.len() - 1].entry_hash
        })
}

/// Combined live hot/checkpointed audit log invariant checked by `verify_checkpointed_suffix`.
pub open spec fn spec_checkpointed_log_valid<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    hot: HotSuffix,
    head: AuditHead,
) -> bool {
    spec_checkpoints_valid(checkpoints)
        && spec_hot_suffix_valid::<H>(checkpoints, hot, head)
}

/// Left-to-right concatenation of archived cold segments.
pub open spec fn spec_concat_segments(segments: Seq<Seq<AuditEntry>>) -> Seq<AuditEntry>
    decreases segments.len(),
{
    if segments.len() == 0 {
        Seq::empty()
    } else {
        spec_concat_segments(segments.drop_last()) + segments.last()
    }
}

/// Spec constructor for sealing a non-empty prefix of hot entries into an `AuditCheckpoint`.
pub open spec fn spec_seal_checkpoint(prefix: Seq<AuditEntry>) -> AuditCheckpoint
    recommends
        prefix.len() > 0,
{
    AuditCheckpoint {
        first_seq: prefix[0].seq,
        last_seq: prefix[prefix.len() - 1].seq,
        first_prev_hash: prefix[0].prev_hash,
        last_hash: prefix[prefix.len() - 1].entry_hash,
    }
}

// --- Helper Lemmas ---

/// Appending a valid anchored segment `seg` onto a valid 1-based chain `prefix`
/// produces a valid 1-based chain `prefix + seg`.
pub proof fn lemma_chain_concat_segment_valid<H: HashAlgorithm>(
    prefix: Seq<AuditEntry>,
    seg: Seq<AuditEntry>,
)
    requires
        spec_chain_valid::<H>(prefix),
        spec_segment_valid::<H>(seg, (prefix.len() as int) + 1, spec_chain_tip_hash(prefix)),
    ensures
        spec_chain_valid::<H>(prefix + seg),
        (prefix + seg).len() == prefix.len() + seg.len(),
        spec_chain_tip_hash(prefix + seg) == (if seg.len() == 0 {
            spec_chain_tip_hash(prefix)
        } else {
            seg[seg.len() - 1].entry_hash
        }),
{
    let combined = prefix + seg;
    assert forall|i: int| 0 <= i < combined.len() implies #[trigger] spec_entry_valid::<H>(combined, i) by {
        if i < prefix.len() {
            assert(spec_entry_valid::<H>(prefix, i));
            assert(combined[i] == prefix[i]);
            if i > 0 {
                assert(combined[i - 1] == prefix[i - 1]);
            }
        } else {
            let j = i - prefix.len();
            assert(0 <= j < seg.len());
            assert(spec_segment_entry_valid::<H>(seg, (prefix.len() as int) + 1, spec_chain_tip_hash(prefix), j));
            assert(combined[i] == seg[j]);
            if j == 0 {
                if prefix.len() == 0 {
                    assert(i == 0);
                    assert(spec_chain_tip_hash(prefix) == spec_genesis_hash());
                } else {
                    assert(i == prefix.len());
                    assert(combined[i - 1] == prefix[prefix.len() - 1]);
                    assert(spec_chain_tip_hash(prefix) == prefix[prefix.len() - 1].entry_hash);
                }
            } else {
                assert(combined[i - 1] == seg[j - 1]);
            }
        }
    };
}

/// Inductively concatenating all archived cold segments yields a valid 1-based chain
/// terminating at `(spec_archived_tip_seq(checkpoints), spec_archived_tip_hash(checkpoints))`.
pub proof fn lemma_archived_segments_valid<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    segments: Seq<Seq<AuditEntry>>,
)
    requires
        spec_checkpoints_valid(checkpoints),
        spec_all_segments_match_checkpoints::<H>(checkpoints, segments),
    ensures
        spec_chain_valid::<H>(spec_concat_segments(segments)),
        spec_concat_segments(segments).len() == spec_archived_tip_seq(checkpoints) as int,
        spec_chain_tip_hash(spec_concat_segments(segments)) == spec_archived_tip_hash(checkpoints),
    decreases checkpoints.len(),
{
    if checkpoints.len() == 0 {
        assert(segments.len() == 0);
    } else {
        let n = checkpoints.len();
        let prev_cps = checkpoints.drop_last();
        let prev_segs = segments.drop_last();

        assert forall|i: int| 0 <= i < prev_cps.len() implies #[trigger] spec_checkpoint_valid_at(prev_cps, i) by {
            assert(spec_checkpoint_valid_at(checkpoints, i));
            assert(prev_cps[i] == checkpoints[i]);
            if i > 0 {
                assert(prev_cps[i - 1] == checkpoints[i - 1]);
            }
        };
        assert forall|i: int| 0 <= i < prev_cps.len() implies #[trigger] spec_checkpoint_matches_segment::<H>(prev_cps[i], prev_segs[i]) by {
            assert(spec_checkpoint_matches_segment::<H>(checkpoints[i], segments[i]));
        };

        lemma_archived_segments_valid::<H>(prev_cps, prev_segs);
        let prev_concat = spec_concat_segments(prev_segs);
        assert(spec_checkpoint_valid_at(checkpoints, n - 1));
        assert(spec_checkpoint_matches_segment::<H>(checkpoints[n - 1], segments[n - 1]));

        let cp = checkpoints[n - 1];
        let seg = segments[n - 1];
        if n == 1 {
            assert(prev_concat.len() == 0);
            assert(cp.first_seq == 1u64);
            assert(cp.first_prev_hash == spec_genesis_hash());
            assert(spec_chain_tip_hash(prev_concat) == spec_genesis_hash());
        } else {
            assert(prev_cps[n - 2] == checkpoints[n - 2]);
            assert(prev_concat.len() == checkpoints[n - 2].last_seq as int);
            assert(spec_chain_tip_hash(prev_concat) == checkpoints[n - 2].last_hash);
            assert((cp.first_seq as int) == (checkpoints[n - 2].last_seq as int) + 1);
            assert(cp.first_prev_hash == checkpoints[n - 2].last_hash);
        }

        lemma_chain_concat_segment_valid::<H>(prev_concat, seg);
        assert(spec_concat_segments(segments) == prev_concat + seg);
    }
}

/// Anchored Segment Prefix Uniqueness Lemma:
/// Under collision resistance of `H`, if two valid anchored segments `s1` and `s2` agree on
/// `entry_hash` at index `k`, then their prefixes `0..=k` AND their starting sequence and anchor
/// `prev_hash` must be completely identical.
pub proof fn lemma_segment_prefix_uniqueness_from_anchor<H: HashAlgorithm>(
    s1: Seq<AuditEntry>,
    start1: int,
    anchor1: Digest,
    s2: Seq<AuditEntry>,
    start2: int,
    anchor2: Digest,
    k: int,
)
    requires
        spec_collision_resistant::<H>(),
        spec_segment_valid::<H>(s1, start1, anchor1),
        spec_segment_valid::<H>(s2, start2, anchor2),
        0 <= k < s1.len(),
        0 <= k < s2.len(),
        s1[k].entry_hash == s2[k].entry_hash,
    ensures
        forall|j: int| 0 <= j <= k ==> s1[j] == s2[j],
        start1 == start2,
        anchor1 == anchor2,
    decreases k,
{
    assert(spec_segment_entry_valid::<H>(s1, start1, anchor1, k));
    assert(spec_segment_entry_valid::<H>(s2, start2, anchor2, k));
    assert(
        H::spec_hash(s1[k].seq, s1[k].prev_hash, s1[k].payload_hash)
            == H::spec_hash(s2[k].seq, s2[k].prev_hash, s2[k].payload_hash)
    );
    assert(s1[k].seq == s2[k].seq);
    assert(s1[k].prev_hash == s2[k].prev_hash);
    assert(s1[k].payload_hash == s2[k].payload_hash);
    assert(s1[k] == s2[k]);
    assert(start1 == start2);

    if k > 0 {
        assert(s1[k - 1].entry_hash == s1[k].prev_hash);
        assert(s2[k - 1].entry_hash == s2[k].prev_hash);
        assert(s1[k - 1].entry_hash == s2[k - 1].entry_hash);
        lemma_segment_prefix_uniqueness_from_anchor::<H>(
            s1, start1, anchor1, s2, start2, anchor2, k - 1,
        );
    } else {
        assert(s1[0].prev_hash == anchor1);
        assert(s2[0].prev_hash == anchor2);
        assert(anchor1 == anchor2);
    }
}

/// Pushing a validly chained new entry onto a valid anchored segment preserves segment validity.
proof fn lemma_segment_push_valid<H: HashAlgorithm>(
    seg: Seq<AuditEntry>,
    start_seq: int,
    anchor_prev_hash: Digest,
    entry: AuditEntry,
)
    requires
        spec_segment_valid::<H>(seg, start_seq, anchor_prev_hash),
        (entry.seq as int) == start_seq + seg.len(),
        entry.prev_hash == (if seg.len() == 0 {
            anchor_prev_hash
        } else {
            seg[seg.len() - 1].entry_hash
        }),
        entry.entry_hash == H::spec_hash(entry.seq, entry.prev_hash, entry.payload_hash),
    ensures
        spec_segment_valid::<H>(seg.push(entry), start_seq, anchor_prev_hash),
{
    let next = seg.push(entry);
    assert forall|i: int| 0 <= i < next.len() implies #[trigger] spec_segment_entry_valid::<H>(next, start_seq, anchor_prev_hash, i) by {
        if i < seg.len() {
            assert(spec_segment_entry_valid::<H>(seg, start_seq, anchor_prev_hash, i));
            assert(next[i] == seg[i]);
            if i > 0 {
                assert(next[i - 1] == seg[i - 1]);
            }
        } else {
            assert(next[i] == entry);
            if i > 0 {
                assert(next[i - 1] == seg[seg.len() - 1]);
            }
        }
    };
}

// --- Core Segmented Audit Log Theorems ---

/// Theorem 1 (Composition Soundness):
/// If the checkpoint chain is valid, every cold segment matches its checkpoint, and the hot
/// suffix + persisted `AuditHead` are valid against the final checkpoint, then concatenating
/// all cold segments followed by the hot suffix forms a valid full 1-based audit chain matching
/// `head` under the exact full-chain predicate `spec_chain_and_head_valid::<H>`.
pub proof fn theorem_composition_soundness<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    segments: Seq<Seq<AuditEntry>>,
    hot: HotSuffix,
    head: AuditHead,
)
    requires
        spec_checkpoints_valid(checkpoints),
        spec_all_segments_match_checkpoints::<H>(checkpoints, segments),
        spec_hot_suffix_valid::<H>(checkpoints, hot, head),
    ensures
        spec_chain_and_head_valid::<H>(spec_concat_segments(segments) + hot, head),
        (spec_concat_segments(segments) + hot).len() == head.last_sequence as int,
{
    lemma_archived_segments_valid::<H>(checkpoints, segments);
    let archived = spec_concat_segments(segments);
    lemma_chain_concat_segment_valid::<H>(archived, hot);
}

/// Theorem 2 (Archival & Pruning Safety):
/// Sealing ANY non-empty contiguous prefix `hot[0..k]` (`0 < k <= hot.len()`) into a new
/// checkpoint and pruning those `k` entries from the hot suffix preserves:
/// 1. `spec_checkpoint_matches_segment(new_cp, prefix)`
/// 2. `spec_checkpoints_valid(checkpoints.push(new_cp))`
/// 3. `spec_hot_suffix_valid(checkpoints.push(new_cp), hot[k..], head)` with `head` UNCHANGED
/// 4. `spec_checkpointed_log_valid(checkpoints.push(new_cp), hot[k..], head)`
pub proof fn theorem_archival_pruning_preserves_validity<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    hot: HotSuffix,
    head: AuditHead,
    k: int,
)
    requires
        spec_checkpoints_valid(checkpoints),
        spec_hot_suffix_valid::<H>(checkpoints, hot, head),
        0 < k <= hot.len(),
    ensures
        ({
            let prefix = hot.subrange(0, k);
            let remaining_hot = hot.subrange(k, hot.len() as int);
            let new_cp = spec_seal_checkpoint(prefix);
            let new_checkpoints = checkpoints.push(new_cp);
            spec_checkpoint_matches_segment::<H>(new_cp, prefix)
                && spec_checkpoints_valid(new_checkpoints)
                && spec_hot_suffix_valid::<H>(new_checkpoints, remaining_hot, head)
                && spec_checkpointed_log_valid::<H>(new_checkpoints, remaining_hot, head)
        }),
{
    let tip_seq: int = spec_archived_tip_seq(checkpoints) as int;
    let tip_hash: Digest = spec_archived_tip_hash(checkpoints);
    let prefix = hot.subrange(0, k);
    let remaining_hot = hot.subrange(k, hot.len() as int);
    let new_cp = spec_seal_checkpoint(prefix);
    let new_checkpoints = checkpoints.push(new_cp);

    assert(spec_segment_entry_valid::<H>(hot, tip_seq + 1, tip_hash, 0));
    assert(spec_segment_entry_valid::<H>(hot, tip_seq + 1, tip_hash, k - 1));
    assert(prefix[0] == hot[0]);
    assert(prefix[k - 1] == hot[k - 1]);
    assert((new_cp.first_seq as int) == tip_seq + 1);
    assert((new_cp.last_seq as int) == tip_seq + k);
    assert(new_cp.first_prev_hash == tip_hash);
    assert(new_cp.last_hash == hot[k - 1].entry_hash);

    // 1. Sealed prefix matches new checkpoint
    assert forall|i: int| 0 <= i < prefix.len() implies #[trigger] spec_segment_entry_valid::<H>(prefix, new_cp.first_seq as int, new_cp.first_prev_hash, i) by {
        assert(spec_segment_entry_valid::<H>(hot, tip_seq + 1, tip_hash, i));
        assert(prefix[i] == hot[i]);
        if i > 0 {
            assert(prefix[i - 1] == hot[i - 1]);
        }
    };
    assert(spec_checkpoint_matches_segment::<H>(new_cp, prefix));

    // 2. Appending new checkpoint preserves checkpoint chain validity
    assert forall|i: int| 0 <= i < new_checkpoints.len() implies #[trigger] spec_checkpoint_valid_at(new_checkpoints, i) by {
        if i < checkpoints.len() {
            assert(spec_checkpoint_valid_at(checkpoints, i));
            assert(new_checkpoints[i] == checkpoints[i]);
            if i > 0 {
                assert(new_checkpoints[i - 1] == checkpoints[i - 1]);
            }
        } else {
            assert(i == checkpoints.len());
            assert(new_checkpoints[i] == new_cp);
            if checkpoints.len() == 0 {
                assert(tip_seq == 0);
                assert(tip_hash == spec_genesis_hash());
            } else {
                assert(new_checkpoints[i - 1] == checkpoints[checkpoints.len() - 1]);
            }
        }
    };
    assert(spec_checkpoints_valid(new_checkpoints));

    // 3. Remaining hot suffix is anchored at new_cp and preserves `head` unchanged
    assert(spec_archived_tip_seq(new_checkpoints) == new_cp.last_seq);
    assert(spec_archived_tip_hash(new_checkpoints) == new_cp.last_hash);
    assert forall|j: int| 0 <= j < remaining_hot.len() implies #[trigger] spec_segment_entry_valid::<H>(remaining_hot, (new_cp.last_seq as int) + 1, new_cp.last_hash, j) by {
        assert(spec_segment_entry_valid::<H>(hot, tip_seq + 1, tip_hash, k + j));
        assert(remaining_hot[j] == hot[k + j]);
        if j == 0 {
            assert(hot[k].prev_hash == hot[k - 1].entry_hash);
        } else {
            assert(remaining_hot[j - 1] == hot[k + j - 1]);
        }
    };
    if remaining_hot.len() == 0 {
        assert(k == hot.len());
        assert(head.last_hash == hot[k - 1].entry_hash);
    } else {
        assert(remaining_hot[remaining_hot.len() - 1] == hot[hot.len() - 1]);
    }
    assert(spec_hot_suffix_valid::<H>(new_checkpoints, remaining_hot, head));
}

/// Theorem 2b (Logical Chain Identity Preservation):
/// Archiving `hot[0..k]` into cold storage and pruning it locally leaves the logical full chain
/// (`spec_concat_segments(segments) + hot`) entry-for-entry identical (zero-loss compaction).
pub proof fn theorem_archival_preserves_logical_chain_identity<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    segments: Seq<Seq<AuditEntry>>,
    hot: HotSuffix,
    head: AuditHead,
    k: int,
)
    requires
        spec_checkpoints_valid(checkpoints),
        spec_all_segments_match_checkpoints::<H>(checkpoints, segments),
        spec_hot_suffix_valid::<H>(checkpoints, hot, head),
        0 < k <= hot.len(),
    ensures
        ({
            let prefix = hot.subrange(0, k);
            let remaining_hot = hot.subrange(k, hot.len() as int);
            let new_cp = spec_seal_checkpoint(prefix);
            let new_checkpoints = checkpoints.push(new_cp);
            let new_segments = segments.push(prefix);
            spec_all_segments_match_checkpoints::<H>(new_checkpoints, new_segments)
                && spec_concat_segments(new_segments) + remaining_hot
                    =~= spec_concat_segments(segments) + hot
        }),
{
    theorem_archival_pruning_preserves_validity::<H>(checkpoints, hot, head, k);
    let prefix = hot.subrange(0, k);
    let remaining_hot = hot.subrange(k, hot.len() as int);
    let new_cp = spec_seal_checkpoint(prefix);
    let new_checkpoints = checkpoints.push(new_cp);
    let new_segments = segments.push(prefix);

    assert forall|i: int| 0 <= i < new_checkpoints.len() implies #[trigger] spec_checkpoint_matches_segment::<H>(new_checkpoints[i], new_segments[i]) by {
        if i < checkpoints.len() {
            assert(spec_checkpoint_matches_segment::<H>(checkpoints[i], segments[i]));
        }
    };
    assert(new_segments.drop_last() =~= segments);
    assert(new_segments.last() == prefix);
    assert(spec_concat_segments(new_segments) == spec_concat_segments(segments) + prefix);
    assert(prefix + remaining_hot =~= hot);
    assert(spec_concat_segments(new_segments) + remaining_hot =~= spec_concat_segments(segments) + hot);
}

// --- Verified Executable Verifiers & Operations ---

/// Verified executable verifier for a checkpoint chain:
/// `verify_checkpoints(&checkpoints) <==> spec_checkpoints_valid(checkpoints@)`.
pub fn verify_checkpoints(checkpoints: &Vec<AuditCheckpoint>) -> (valid: bool)
    ensures
        valid <==> spec_checkpoints_valid(checkpoints@),
{
    let n = checkpoints.len();
    let mut i: usize = 0;

    while i < n
        invariant
            0 <= i <= n,
            n == checkpoints.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] spec_checkpoint_valid_at(checkpoints@, j),
        decreases n - i,
    {
        let cp = checkpoints[i];
        if cp.first_seq > cp.last_seq {
            assert(!spec_checkpoint_valid_at(checkpoints@, i as int));
            return false;
        }
        if i == 0 {
            if cp.first_seq != 1u64 || !digest_eq(cp.first_prev_hash, GENESIS_HASH) {
                assert(!spec_checkpoint_valid_at(checkpoints@, 0));
                return false;
            }
        } else {
            let prev = checkpoints[i - 1];
            let expected_first = match prev.last_seq.checked_add(1u64) {
                Some(v) => v,
                None => {
                    assert((cp.first_seq as int) <= u64::MAX as int);
                    assert(!spec_checkpoint_valid_at(checkpoints@, i as int));
                    return false;
                }
            };
            if cp.first_seq != expected_first || !digest_eq(cp.first_prev_hash, prev.last_hash) {
                assert(!spec_checkpoint_valid_at(checkpoints@, i as int));
                return false;
            }
        }
        assert(spec_checkpoint_valid_at(checkpoints@, i as int));
        i += 1;
    }

    true
}

/// Verified executable verifier for an anchored contiguous segment:
/// `verify_segment::<H>(&seg, start_seq, anchor) <==> spec_segment_valid::<H>(seg@, start_seq as int, anchor)`.
pub fn verify_segment<H: HashAlgorithm>(
    seg: &Vec<AuditEntry>,
    start_seq: u64,
    anchor_prev_hash: Digest,
) -> (valid: bool)
    ensures
        valid <==> spec_segment_valid::<H>(seg@, start_seq as int, anchor_prev_hash),
{
    let n = seg.len();
    let mut i: usize = 0;
    let mut expected_seq: u64 = start_seq;
    let mut expected_prev: Digest = anchor_prev_hash;

    while i < n
        invariant
            0 <= i <= n,
            n == seg.len(),
            i < n ==> (expected_seq as int) == (start_seq as int) + (i as int),
            i == 0 ==> expected_prev == anchor_prev_hash,
            i > 0 ==> expected_prev == seg@[i as int - 1].entry_hash,
            forall|j: int|
                0 <= j < i ==> #[trigger] spec_segment_entry_valid::<H>(
                    seg@,
                    start_seq as int,
                    anchor_prev_hash,
                    j,
                ),
        decreases n - i,
    {
        let entry = seg[i];
        if entry.seq != expected_seq {
            assert(!spec_segment_entry_valid::<H>(seg@, start_seq as int, anchor_prev_hash, i as int));
            return false;
        }
        if !digest_eq(entry.prev_hash, expected_prev) {
            assert(!spec_segment_entry_valid::<H>(seg@, start_seq as int, anchor_prev_hash, i as int));
            return false;
        }
        let recomputed = H::hash_entry(entry.seq, entry.prev_hash, entry.payload_hash);
        if !digest_eq(recomputed, entry.entry_hash) {
            assert(!spec_segment_entry_valid::<H>(seg@, start_seq as int, anchor_prev_hash, i as int));
            return false;
        }

        assert(spec_segment_entry_valid::<H>(seg@, start_seq as int, anchor_prev_hash, i as int));

        expected_prev = entry.entry_hash;
        i += 1;
        if i < n {
            match expected_seq.checked_add(1u64) {
                Some(next_seq) => {
                    expected_seq = next_seq;
                }
                None => {
                    assert((seg@[i as int].seq as int) <= u64::MAX as int);
                    assert(!spec_segment_entry_valid::<H>(seg@, start_seq as int, anchor_prev_hash, i as int));
                    return false;
                }
            }
        }
    }

    true
}

/// Verified executable verifier matching an archived cold segment against its signed checkpoint:
/// `verify_checkpoint_segment::<H>(cp, &seg) <==> spec_checkpoint_matches_segment::<H>(cp, seg@)`.
pub fn verify_checkpoint_segment<H: HashAlgorithm>(
    cp: AuditCheckpoint,
    seg: &Vec<AuditEntry>,
) -> (valid: bool)
    ensures
        valid <==> spec_checkpoint_matches_segment::<H>(cp, seg@),
{
    if cp.first_seq > cp.last_seq {
        return false;
    }
    let n = seg.len();
    if n == 0 {
        return false;
    }
    if !verify_segment::<H>(seg, cp.first_seq, cp.first_prev_hash) {
        return false;
    }
    let last = seg[n - 1];
    assert(spec_segment_entry_valid::<H>(seg@, cp.first_seq as int, cp.first_prev_hash, (n - 1) as int));
    last.seq == cp.last_seq && digest_eq(last.entry_hash, cp.last_hash)
}

/// Verified executable fast verifier for a checkpointed audit log (checkpoints + hot suffix + head):
/// `verify_checkpointed_suffix::<H>(&checkpoints, &hot, head) <==> spec_checkpointed_log_valid::<H>(checkpoints@, hot@, head)`.
pub fn verify_checkpointed_suffix<H: HashAlgorithm>(
    checkpoints: &Vec<AuditCheckpoint>,
    hot: &Vec<AuditEntry>,
    head: AuditHead,
) -> (valid: bool)
    ensures
        valid <==> spec_checkpointed_log_valid::<H>(checkpoints@, hot@, head),
{
    if !verify_checkpoints(checkpoints) {
        return false;
    }
    let (tip_seq, tip_hash) = if checkpoints.len() == 0 {
        (0u64, GENESIS_HASH)
    } else {
        let last_cp = checkpoints[checkpoints.len() - 1];
        (last_cp.last_seq, last_cp.last_hash)
    };
    assert(tip_seq == spec_archived_tip_seq(checkpoints@));
    assert(tip_hash == spec_archived_tip_hash(checkpoints@));

    let hot_len = hot.len();
    if hot_len == 0 {
        return head.last_sequence == tip_seq && digest_eq(head.last_hash, tip_hash);
    }

    let start_seq = match tip_seq.checked_add(1u64) {
        Some(s) => s,
        None => {
            assert((hot@[0].seq as int) <= u64::MAX as int);
            assert(!spec_segment_entry_valid::<H>(hot@, (tip_seq as int) + 1, tip_hash, 0));
            return false;
        }
    };

    if !verify_segment::<H>(hot, start_seq, tip_hash) {
        return false;
    }

    let tip = hot[hot_len - 1];
    assert(spec_segment_entry_valid::<H>(hot@, (tip_seq as int) + 1, tip_hash, (hot_len - 1) as int));
    head.last_sequence == tip.seq && digest_eq(head.last_hash, tip.entry_hash)
}

/// Verified executable archival & local pruning operation:
/// Seals `hot[0..k]` into a checkpoint, pushes it onto `checkpoints`, prunes those `k` entries
/// from `hot`, leaves `head` untouched (`&AuditHead`), and preserves `spec_checkpointed_log_valid`.
pub fn archive_hot_prefix<H: HashAlgorithm>(
    checkpoints: &mut Vec<AuditCheckpoint>,
    hot: &mut Vec<AuditEntry>,
    head: &AuditHead,
    k: usize,
) -> (archived: (AuditCheckpoint, Vec<AuditEntry>))
    requires
        spec_checkpointed_log_valid::<H>(old(checkpoints)@, old(hot)@, *head),
        0 < k <= old(hot)@.len(),
    ensures
        archived.1@ =~= old(hot)@.subrange(0, k as int),
        archived.0 == spec_seal_checkpoint(archived.1@),
        spec_checkpoint_matches_segment::<H>(archived.0, archived.1@),
        final(checkpoints)@ =~= old(checkpoints)@.push(archived.0),
        final(hot)@ =~= old(hot)@.subrange(k as int, old(hot)@.len() as int),
        spec_checkpointed_log_valid::<H>(final(checkpoints)@, final(hot)@, *head),
{
    let ghost orig_cps = old(checkpoints)@;
    let ghost orig_hot = old(hot)@;
    let n = hot.len();

    let mut sealed: Vec<AuditEntry> = Vec::new();
    let mut i: usize = 0;
    while i < k
        invariant
            0 <= i <= k,
            k <= n,
            hot@ == orig_hot,
            n == orig_hot.len(),
            sealed@ =~= orig_hot.subrange(0, i as int),
        decreases k - i,
    {
        sealed.push(hot[i]);
        i += 1;
    }

    let mut kept: Vec<AuditEntry> = Vec::new();
    let mut j: usize = k;
    while j < n
        invariant
            k <= j <= n,
            hot@ == orig_hot,
            n == orig_hot.len(),
            kept@ =~= orig_hot.subrange(k as int, j as int),
        decreases n - j,
    {
        kept.push(hot[j]);
        j += 1;
    }

    let first = sealed[0];
    let last = sealed[k - 1];
    let new_cp = AuditCheckpoint {
        first_seq: first.seq,
        last_seq: last.seq,
        first_prev_hash: first.prev_hash,
        last_hash: last.entry_hash,
    };

    checkpoints.push(new_cp);
    *hot = kept;

    proof {
        theorem_archival_pruning_preserves_validity::<H>(orig_cps, orig_hot, *head, k as int);
        assert(sealed@ =~= orig_hot.subrange(0, k as int));
        assert(hot@ =~= orig_hot.subrange(k as int, orig_hot.len() as int));
        assert(checkpoints@ =~= orig_cps.push(new_cp));
    }

    (new_cp, sealed)
}

/// Verified executable append on a checkpointed audit log:
/// Appending a new entry after arbitrary archival/pruning preserves `spec_checkpointed_log_valid`.
pub fn append_hot_entry_with_head<H: HashAlgorithm>(
    checkpoints: &Vec<AuditCheckpoint>,
    hot: &mut Vec<AuditEntry>,
    head: &mut AuditHead,
    payload_hash: Digest,
) -> (res: Result<AuditEntry, ChainError>)
    requires
        spec_checkpointed_log_valid::<H>(checkpoints@, old(hot)@, *old(head)),
    ensures
        match res {
            Ok(entry) => {
                final(hot)@ == old(hot)@.push(entry)
                    && final(head).last_sequence == entry.seq
                    && final(head).last_hash == entry.entry_hash
                    && (entry.seq as int) == (old(head).last_sequence as int) + 1
                    && entry.prev_hash == old(head).last_hash
                    && spec_checkpointed_log_valid::<H>(checkpoints@, final(hot)@, *final(head))
            }
            Err(ChainError::SequenceOverflow) => {
                old(head).last_sequence == u64::MAX
                    && final(hot)@ == old(hot)@
                    && *final(head) == *old(head)
            }
        },
{
    let next_seq = match head.last_sequence.checked_add(1u64) {
        Some(s) => s,
        None => return Err(ChainError::SequenceOverflow),
    };
    let prev_hash = head.last_hash;
    let entry_hash = H::hash_entry(next_seq, prev_hash, payload_hash);
    let entry = AuditEntry {
        seq: next_seq,
        prev_hash,
        payload_hash,
        entry_hash,
    };

    let ghost orig_hot = old(hot)@;
    hot.push(entry);
    *head = AuditHead {
        last_sequence: next_seq,
        last_hash: entry_hash,
    };

    proof {
        let tip_seq: int = spec_archived_tip_seq(checkpoints@) as int;
        let tip_hash: Digest = spec_archived_tip_hash(checkpoints@);
        lemma_segment_push_valid::<H>(orig_hot, tip_seq + 1, tip_hash, entry);
    }

    Ok(entry)
}

// --- Theorem 3: Tamper, Gap, Truncation & Forged-Checkpoint Detection ---

/// Theorem 3a: Any gap, overlap, genesis break, inverted range, or hash-link break in
/// `checkpoints` at index `k` violates `spec_checkpoints_valid`.
pub proof fn theorem_checkpoint_gap_or_break_detected(
    checkpoints: CheckpointList,
    k: int,
)
    requires
        0 <= k < checkpoints.len(),
        checkpoints[k].first_seq > checkpoints[k].last_seq
            || (k == 0 && (checkpoints[0].first_seq != 1u64
                || checkpoints[0].first_prev_hash != spec_genesis_hash()))
            || (k > 0 && ((checkpoints[k].first_seq as int) != (checkpoints[k - 1].last_seq as int) + 1
                || checkpoints[k].first_prev_hash != checkpoints[k - 1].last_hash)),
    ensures
        !spec_checkpoints_valid(checkpoints),
{
    assert(!spec_checkpoint_valid_at(checkpoints, k));
}

/// Executable proof: any checkpoint gap/break causes `verify_checkpointed_suffix` to return `false`.
pub fn verified_checkpoint_gap_causes_verify_false<H: HashAlgorithm>(
    checkpoints: &Vec<AuditCheckpoint>,
    hot: &Vec<AuditEntry>,
    head: AuditHead,
    k: usize,
) -> (result: bool)
    requires
        (k as int) < checkpoints@.len(),
        checkpoints@[k as int].first_seq > checkpoints@[k as int].last_seq
            || (k == 0 && (checkpoints@[0].first_seq != 1u64
                || checkpoints@[0].first_prev_hash != spec_genesis_hash()))
            || (k > 0 && ((checkpoints@[k as int].first_seq as int)
                != (checkpoints@[k as int - 1].last_seq as int) + 1
                || checkpoints@[k as int].first_prev_hash != checkpoints@[k as int - 1].last_hash)),
    ensures
        result == false,
{
    proof {
        theorem_checkpoint_gap_or_break_detected(checkpoints@, k as int);
    }
    verify_checkpointed_suffix::<H>(checkpoints, hot, head)
}

/// Theorem 3b: Any sequence gap or hash-link break between the final checkpoint (or genesis)
/// and the hot suffix — or inside the hot suffix — violates `spec_hot_suffix_valid`.
pub proof fn theorem_hot_boundary_or_link_break_detected<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    hot: HotSuffix,
    head: AuditHead,
    k: int,
)
    requires
        0 <= k < hot.len(),
        (hot[k].seq as int) != (spec_archived_tip_seq(checkpoints) as int) + k + 1
            || (k == 0 && hot[0].prev_hash != spec_archived_tip_hash(checkpoints))
            || (k > 0 && hot[k].prev_hash != hot[k - 1].entry_hash),
    ensures
        !spec_hot_suffix_valid::<H>(checkpoints, hot, head),
{
    let tip_seq: int = spec_archived_tip_seq(checkpoints) as int;
    let tip_hash: Digest = spec_archived_tip_hash(checkpoints);
    assert(!spec_segment_entry_valid::<H>(hot, tip_seq + 1, tip_hash, k));
}

/// Executable proof: any checkpoint-to-hot boundary gap or link break causes
/// `verify_checkpointed_suffix` to return `false`.
pub fn verified_hot_boundary_gap_causes_verify_false<H: HashAlgorithm>(
    checkpoints: &Vec<AuditCheckpoint>,
    hot: &Vec<AuditEntry>,
    head: AuditHead,
    k: usize,
) -> (result: bool)
    requires
        (k as int) < hot@.len(),
        (hot@[k as int].seq as int) != (spec_archived_tip_seq(checkpoints@) as int) + (k as int) + 1
            || (k == 0 && hot@[0].prev_hash != spec_archived_tip_hash(checkpoints@))
            || (k > 0 && hot@[k as int].prev_hash != hot@[k as int - 1].entry_hash),
    ensures
        result == false,
{
    proof {
        theorem_hot_boundary_or_link_break_detected::<H>(checkpoints@, hot@, head, k as int);
    }
    verify_checkpointed_suffix::<H>(checkpoints, hot, head)
}

/// Theorem 3c: Any truncation or forged `AuditHead` mismatch violates `spec_hot_suffix_valid`.
pub proof fn theorem_truncation_or_head_mismatch_detected<H: HashAlgorithm>(
    checkpoints: CheckpointList,
    hot: HotSuffix,
    head: AuditHead,
)
    requires
        (head.last_sequence as int) != (spec_archived_tip_seq(checkpoints) as int) + hot.len()
            || head.last_hash != (if hot.len() == 0 {
                spec_archived_tip_hash(checkpoints)
            } else {
                hot[hot.len() - 1].entry_hash
            }),
    ensures
        !spec_hot_suffix_valid::<H>(checkpoints, hot, head),
{
}

/// Executable proof: truncation or head mismatch causes `verify_checkpointed_suffix` to return `false`.
pub fn verified_truncation_causes_verify_false<H: HashAlgorithm>(
    checkpoints: &Vec<AuditCheckpoint>,
    hot: &Vec<AuditEntry>,
    head: AuditHead,
) -> (result: bool)
    requires
        (head.last_sequence as int) != (spec_archived_tip_seq(checkpoints@) as int) + hot@.len()
            || head.last_hash != (if hot@.len() == 0 {
                spec_archived_tip_hash(checkpoints@)
            } else {
                hot@[hot@.len() - 1].entry_hash
            }),
    ensures
        result == false,
{
    proof {
        theorem_truncation_or_head_mismatch_detected::<H>(checkpoints@, hot@, head);
    }
    verify_checkpointed_suffix::<H>(checkpoints, hot, head)
}

/// Theorem 3d (Forged Final Checkpoint Hash Detection Against Trusted `AuditHead`):
/// Under collision resistance of `H`, if an attacker forges the final checkpoint's `last_hash`
/// (`spec_archived_tip_hash(tampered_cps) != spec_archived_tip_hash(orig_cps)`), EVEN IF the
/// attacker completely rewrites and recomputes the entire hot suffix `tampered_hot`, verification
/// against the trusted `AuditHead` MUST fail.
pub proof fn theorem_forged_final_checkpoint_hash_detected<H: HashAlgorithm>(
    orig_cps: CheckpointList,
    orig_hot: HotSuffix,
    tampered_cps: CheckpointList,
    tampered_hot: HotSuffix,
    head: AuditHead,
)
    requires
        spec_collision_resistant::<H>(),
        spec_hot_suffix_valid::<H>(orig_cps, orig_hot, head),
        spec_archived_tip_seq(tampered_cps) == spec_archived_tip_seq(orig_cps),
        spec_archived_tip_hash(tampered_cps) != spec_archived_tip_hash(orig_cps),
    ensures
        !spec_hot_suffix_valid::<H>(tampered_cps, tampered_hot, head),
{
    if spec_hot_suffix_valid::<H>(tampered_cps, tampered_hot, head) {
        assert(tampered_hot.len() == orig_hot.len());
        if orig_hot.len() == 0 {
            assert(head.last_hash == spec_archived_tip_hash(orig_cps));
            assert(head.last_hash == spec_archived_tip_hash(tampered_cps));
            assert(false);
        } else {
            let last_idx = orig_hot.len() - 1;
            assert(orig_hot[last_idx].entry_hash == head.last_hash);
            assert(tampered_hot[last_idx].entry_hash == head.last_hash);
            lemma_segment_prefix_uniqueness_from_anchor::<H>(
                orig_hot,
                (spec_archived_tip_seq(orig_cps) as int) + 1,
                spec_archived_tip_hash(orig_cps),
                tampered_hot,
                (spec_archived_tip_seq(tampered_cps) as int) + 1,
                spec_archived_tip_hash(tampered_cps),
                last_idx,
            );
            assert(spec_archived_tip_hash(orig_cps) == spec_archived_tip_hash(tampered_cps));
            assert(false);
        }
    }
}

/// Executable proof: forging the final checkpoint's `last_hash` (even with a recomputed hot
/// suffix) causes `verify_checkpointed_suffix` to return `false`.
pub fn verified_forged_checkpoint_hash_causes_verify_false<H: HashAlgorithm>(
    orig_cps: &Vec<AuditCheckpoint>,
    orig_hot: &Vec<AuditEntry>,
    tampered_cps: &Vec<AuditCheckpoint>,
    tampered_hot: &Vec<AuditEntry>,
    head: AuditHead,
) -> (result: bool)
    requires
        spec_collision_resistant::<H>(),
        spec_hot_suffix_valid::<H>(orig_cps@, orig_hot@, head),
        spec_archived_tip_seq(tampered_cps@) == spec_archived_tip_seq(orig_cps@),
        spec_archived_tip_hash(tampered_cps@) != spec_archived_tip_hash(orig_cps@),
    ensures
        result == false,
{
    proof {
        theorem_forged_final_checkpoint_hash_detected::<H>(
            orig_cps@,
            orig_hot@,
            tampered_cps@,
            tampered_hot@,
            head,
        );
    }
    verify_checkpointed_suffix::<H>(tampered_cps, tampered_hot, head)
}

/// Theorem 3d-cold (Tampered Archived Segment Detection Against Signed Checkpoint):
/// Under collision resistance of `H`, altering ANY payload in an archived cold segment `orig_seg`
/// (even while recomputing all subsequent hashes inside that segment) causes
/// `spec_checkpoint_matches_segment` (and `verify_checkpoint_segment`) to reject it.
pub proof fn theorem_tampered_cold_segment_detected<H: HashAlgorithm>(
    cp: AuditCheckpoint,
    orig_seg: Seq<AuditEntry>,
    tampered_seg: Seq<AuditEntry>,
    k: int,
)
    requires
        spec_collision_resistant::<H>(),
        spec_checkpoint_matches_segment::<H>(cp, orig_seg),
        tampered_seg.len() == orig_seg.len(),
        0 <= k < orig_seg.len(),
        tampered_seg[k].payload_hash != orig_seg[k].payload_hash,
    ensures
        !spec_checkpoint_matches_segment::<H>(cp, tampered_seg),
{
    if spec_checkpoint_matches_segment::<H>(cp, tampered_seg) {
        let last_idx = orig_seg.len() - 1;
        assert(orig_seg[last_idx].entry_hash == cp.last_hash);
        assert(tampered_seg[last_idx].entry_hash == cp.last_hash);
        lemma_segment_prefix_uniqueness_from_anchor::<H>(
            orig_seg,
            cp.first_seq as int,
            cp.first_prev_hash,
            tampered_seg,
            cp.first_seq as int,
            cp.first_prev_hash,
            last_idx,
        );
        assert(orig_seg[k] == tampered_seg[k]);
        assert(false);
    }
}

/// Executable proof: tampering with any entry in an archived cold segment causes
/// `verify_checkpoint_segment` to return `false`.
pub fn verified_tampered_cold_segment_causes_verify_false<H: HashAlgorithm>(
    cp: AuditCheckpoint,
    orig_seg: &Vec<AuditEntry>,
    tampered_seg: &Vec<AuditEntry>,
    k: usize,
) -> (result: bool)
    requires
        spec_collision_resistant::<H>(),
        spec_checkpoint_matches_segment::<H>(cp, orig_seg@),
        tampered_seg@.len() == orig_seg@.len(),
        (k as int) < orig_seg@.len(),
        tampered_seg@[k as int].payload_hash != orig_seg@[k as int].payload_hash,
    ensures
        result == false,
{
    proof {
        theorem_tampered_cold_segment_detected::<H>(cp, orig_seg@, tampered_seg@, k as int);
    }
    verify_checkpoint_segment::<H>(cp, tampered_seg)
}

/// Theorem 3d-deep (End-to-End Deep Cold Tamper Detection Against Trusted `AuditHead`):
/// Combining Composition Soundness (Theorem 1) with Historical Tamper Detection:
/// If the original segmented log (`orig_cps`, `orig_segments`, `orig_hot`, `head`) is valid,
/// and an attacker produces ANY alternative segmented log (`tampered_cps`, `tampered_segments`,
/// `tampered_hot`) matching the same trusted `head` whose concatenated logical chain differs in
/// `payload_hash` at ANY historical index `k` (e.g., inside an archived S3 segment) — EVEN if
/// the attacker forges all subsequent checkpoints and recomputes the entire hot suffix — deep
/// verification (`spec_checkpoints_valid && spec_all_segments_match_checkpoints && spec_hot_suffix_valid`)
/// MUST fail.
pub proof fn theorem_deep_cold_tamper_detected_against_head<H: HashAlgorithm>(
    orig_cps: CheckpointList,
    orig_segments: Seq<Seq<AuditEntry>>,
    orig_hot: HotSuffix,
    tampered_cps: CheckpointList,
    tampered_segments: Seq<Seq<AuditEntry>>,
    tampered_hot: HotSuffix,
    head: AuditHead,
    k: int,
)
    requires
        spec_collision_resistant::<H>(),
        spec_checkpoints_valid(orig_cps),
        spec_all_segments_match_checkpoints::<H>(orig_cps, orig_segments),
        spec_hot_suffix_valid::<H>(orig_cps, orig_hot, head),
        0 <= k < (spec_concat_segments(orig_segments) + orig_hot).len(),
        (spec_concat_segments(tampered_segments) + tampered_hot).len()
            == (spec_concat_segments(orig_segments) + orig_hot).len(),
        (spec_concat_segments(tampered_segments) + tampered_hot)[k].payload_hash
            != (spec_concat_segments(orig_segments) + orig_hot)[k].payload_hash,
    ensures
        !(spec_checkpoints_valid(tampered_cps)
            && spec_all_segments_match_checkpoints::<H>(tampered_cps, tampered_segments)
            && spec_hot_suffix_valid::<H>(tampered_cps, tampered_hot, head)),
{
    if spec_checkpoints_valid(tampered_cps)
        && spec_all_segments_match_checkpoints::<H>(tampered_cps, tampered_segments)
        && spec_hot_suffix_valid::<H>(tampered_cps, tampered_hot, head)
    {
        theorem_composition_soundness::<H>(orig_cps, orig_segments, orig_hot, head);
        theorem_composition_soundness::<H>(tampered_cps, tampered_segments, tampered_hot, head);
        let orig_full = spec_concat_segments(orig_segments) + orig_hot;
        let tampered_full = spec_concat_segments(tampered_segments) + tampered_hot;
        theorem_historical_tamper_detected_against_tip::<H>(orig_full, tampered_full, k);
        assert(false);
    }
}

/// Theorem 3e (Tampered Hot Entry Detection Against Trusted `AuditHead`):
/// Under collision resistance of `H`, altering ANY entry `k` in the hot suffix (even while
/// recomputing subsequent hot hashes AND/OR forging checkpoints) MUST fail verification against
/// the trusted `AuditHead`.
pub proof fn theorem_tampered_hot_entry_detected<H: HashAlgorithm>(
    orig_cps: CheckpointList,
    orig_hot: HotSuffix,
    tampered_cps: CheckpointList,
    tampered_hot: HotSuffix,
    head: AuditHead,
    k: int,
)
    requires
        spec_collision_resistant::<H>(),
        spec_hot_suffix_valid::<H>(orig_cps, orig_hot, head),
        0 <= k < orig_hot.len(),
        tampered_hot.len() == orig_hot.len(),
        tampered_hot[k].payload_hash != orig_hot[k].payload_hash,
    ensures
        !spec_hot_suffix_valid::<H>(tampered_cps, tampered_hot, head),
{
    if spec_hot_suffix_valid::<H>(tampered_cps, tampered_hot, head) {
        let last_idx = orig_hot.len() - 1;
        assert(orig_hot[last_idx].entry_hash == head.last_hash);
        assert(tampered_hot[last_idx].entry_hash == head.last_hash);
        lemma_segment_prefix_uniqueness_from_anchor::<H>(
            orig_hot,
            (spec_archived_tip_seq(orig_cps) as int) + 1,
            spec_archived_tip_hash(orig_cps),
            tampered_hot,
            (spec_archived_tip_seq(tampered_cps) as int) + 1,
            spec_archived_tip_hash(tampered_cps),
            last_idx,
        );
        assert(orig_hot[k] == tampered_hot[k]);
        assert(false);
    }
}

/// Executable proof: tampering with any hot entry (even with suffix recomputation) causes
/// `verify_checkpointed_suffix` to return `false`.
pub fn verified_tampered_hot_entry_causes_verify_false<H: HashAlgorithm>(
    orig_cps: &Vec<AuditCheckpoint>,
    orig_hot: &Vec<AuditEntry>,
    tampered_cps: &Vec<AuditCheckpoint>,
    tampered_hot: &Vec<AuditEntry>,
    head: AuditHead,
    k: usize,
) -> (result: bool)
    requires
        spec_collision_resistant::<H>(),
        spec_hot_suffix_valid::<H>(orig_cps@, orig_hot@, head),
        (k as int) < orig_hot@.len(),
        tampered_hot@.len() == orig_hot@.len(),
        tampered_hot@[k as int].payload_hash != orig_hot@[k as int].payload_hash,
    ensures
        result == false,
{
    proof {
        theorem_tampered_hot_entry_detected::<H>(
            orig_cps@,
            orig_hot@,
            tampered_cps@,
            tampered_hot@,
            head,
            k as int,
        );
    }
    verify_checkpointed_suffix::<H>(tampered_cps, tampered_hot, head)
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

/// Verified end-to-end segmented hot/cold archival flow:
/// 1. Appends `p0, p1` (`seq = 1, 2`) to hot suffix with empty checkpoints.
/// 2. Seals & prunes prefix `k = 1` (`seq = 1`) into cold segment 0 -> verifies segment + hot suffix.
/// 3. Appends `p2` (`seq = 3`) -> verifies unbroken chain continuity across checkpoint boundary.
/// 4. Seals & prunes remaining `k = 2` (`seq = 2..=3`) leaving `hot` empty while `head.last_sequence == 3`.
/// 5. Witnesses full composition soundness (`spec_chain_and_head_valid` on `seg0 + seg1 + hot`).
pub fn verified_build_archive_and_append_segmented_chain(
    p0: Digest,
    p1: Digest,
    p2: Digest,
) -> (res: (Vec<AuditCheckpoint>, Vec<AuditEntry>, AuditHead))
    ensures
        res.0@.len() == 2,
        res.1@.len() == 0,
        res.2.last_sequence == 3,
        spec_checkpointed_log_valid::<DeterministicMixHash>(res.0@, res.1@, res.2),
{
    let mut checkpoints: Vec<AuditCheckpoint> = Vec::new();
    let mut hot: Vec<AuditEntry> = Vec::new();
    let mut head: AuditHead = genesis_head();
    assert(spec_checkpointed_log_valid::<DeterministicMixHash>(checkpoints@, hot@, head));

    let r0 = append_hot_entry_with_head::<DeterministicMixHash>(&checkpoints, &mut hot, &mut head, p0);
    assert(r0.is_ok());
    let r1 = append_hot_entry_with_head::<DeterministicMixHash>(&checkpoints, &mut hot, &mut head, p1);
    assert(r1.is_ok());

    let (cp0, seg0) = archive_hot_prefix::<DeterministicMixHash>(&mut checkpoints, &mut hot, &head, 1);
    let seg0_ok = verify_checkpoint_segment::<DeterministicMixHash>(cp0, &seg0);
    assert(seg0_ok);
    let mid_ok = verify_checkpointed_suffix::<DeterministicMixHash>(&checkpoints, &hot, head);
    assert(mid_ok);

    let r2 = append_hot_entry_with_head::<DeterministicMixHash>(&checkpoints, &mut hot, &mut head, p2);
    assert(r2.is_ok());

    let (cp1, seg1) = archive_hot_prefix::<DeterministicMixHash>(&mut checkpoints, &mut hot, &head, 2);
    let seg1_ok = verify_checkpoint_segment::<DeterministicMixHash>(cp1, &seg1);
    assert(seg1_ok);
    let final_ok = verify_checkpointed_suffix::<DeterministicMixHash>(&checkpoints, &hot, head);
    assert(final_ok);

    proof {
        let segs = seq![seg0@, seg1@];
        assert(spec_all_segments_match_checkpoints::<DeterministicMixHash>(checkpoints@, segs));
        theorem_composition_soundness::<DeterministicMixHash>(checkpoints@, segs, hot@, head);
        assert(spec_chain_and_head_valid::<DeterministicMixHash>(
            spec_concat_segments(segs) + hot@,
            head,
        ));
    }

    (checkpoints, hot, head)
}

} // verus!

fn main() {}
