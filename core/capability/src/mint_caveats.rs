//! ⛔ **Core `-N` rule 4: a mint at a caller's request is judged as a
//! delegation from the presented leaf `[MUST]`** (post-0.8.4 `-N` DRAFT 1 N1;
//! §6.2 *Mints at a caller's request*, rule 4; §5.7 `mint_caveats`).
//!
//! A mint at a caller's request is a ROOT (`parent: null`, and `minted_under`
//! is no §5.5 link), so no chain walk ever puts it beneath the presented leaf:
//! without this rule a holder whose leaf carries `no_delegation` and covers
//! `request` minted a caveat-free root and delegated it, and through
//! `configure` passed it on to every peer a policy entry names.
//!
//! **The depth arithmetic lives here and only here.** Every site that mints at
//! a caller's request (`request`, `configure`, `register`, the handshake and
//! `renew` under a policy entry, IDENTITY's controller caps) calls
//! [`mint_caveats`]; none restates it.

use crate::{caveats_hold, CapabilityToken, DelegationCaveats};

/// What rule 4 gives a mint: the `max_delegation_depth` the minted authority
/// carries (`None`: none in force) and the least `max_delegation_ttl` in force
/// (`None`: none), which CLAMPS the minted lifetime and is not carried (`-N` §9
/// item 4: the ttl is a clamp, not a carry).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MintCarry {
    /// The hops that remain: `min over j of (D_j − (j + 1))`.
    pub depth: Option<u64>,
    /// The least `max_delegation_ttl` of the chain, in ms.
    pub ttl: Option<u64>,
}

impl MintCarry {
    /// The `delegation_caveats` a minted token carries: the depth that
    /// remains, and nothing else. `None` when no depth is in force, so a chain
    /// with no caveats mints none (ONE VALUE, ONE ENCODING: absent, never `{}`).
    pub fn caveats(&self) -> Option<DelegationCaveats> {
        self.depth.map(|d| DelegationCaveats {
            no_delegation: None,
            max_delegation_depth: Some(d),
            max_delegation_ttl: None,
            unknown_keys: Vec::new(),
        })
    }

    /// Rule 4's time half: `expires_at` no later than `created_at` plus the
    /// least `max_delegation_ttl` in force (`MIN_DEFINED` with `expires_at`).
    /// The peer clamps; it never refuses on the ttl (`-N` §2 item 5). A bound
    /// that overflows drops out, as §6.2 step 4's terms do.
    pub fn clamp_expiry(&self, created_at: u64, expires_at: Option<u64>) -> Option<u64> {
        let Some(bound) = self.ttl.and_then(|t| created_at.checked_add(t)) else {
            return expires_at;
        };
        Some(expires_at.map_or(bound, |e| e.min(bound)))
    }

    /// The carry a mint makes when the chain it reads DENIES a child or does
    /// not resolve, at a mint that does not refuse (the handshake and
    /// IDENTITY's cascade, which deliver under an entry `configure` already
    /// admitted): `max_delegation_depth: 0` — usable, never delegated — with
    /// the ttl the chain did give, so the lifetime clamp still holds. Fail
    /// closed: never a token that passes authority on.
    pub fn fail_closed(self) -> Self {
        Self {
            depth: Some(0),
            ..self
        }
    }
}

/// §5.7 `mint_caveats(chain, created_at)` (core `-N` DRAFT 1).
///
/// `chain` is the presented capability's, `[leaf, …, root]` (§5.5); for stored
/// authority, the authority followed by the chain its `minted_under` names.
/// The minted authority is read as a CHILD of the leaf: `chain[j]` is its
/// parent at depth `j`, the convention §5.5 calls `check_delegation_caveats`
/// with — so the minted authority is `j + 1` hops below `chain[j]`, and carries
/// `min over j of (D_j − (j + 1))`.
///
/// `Err` is rule 4's refusal (`403 capability_denied`), carrying what was
/// computed so a caller that clamps rather than refuses can still clamp. The
/// CALLER applies the empty-grants exemption (`-N` N-e): a mint whose `grants`
/// is empty passes nothing on and is never refused for a caveat.
///
/// The ttl test passes by construction (the child's lifetime is the ttl
/// bound), so what refuses is a property of the chain alone: `no_delegation`
/// on the leaf, a depth exhausted at any link, a caveat not understood.
pub fn mint_caveats(chain: &[CapabilityToken], created_at: u64) -> Result<MintCarry, MintCarry> {
    let mut carry = MintCarry::default();
    for (j, link) in chain.iter().enumerate() {
        // A block not understood carries nothing and denies below.
        let Some(c) = link.delegation_caveats.as_ref() else {
            continue;
        };
        if c.has_unknown_restriction() {
            continue;
        }
        let hops = j as u64 + 1;
        if let Some(d) = c.max_delegation_depth {
            // Below `hops` the link denies in the loop below; the term is
            // only defined where it is admitted.
            if d >= hops {
                let left = d - hops;
                carry.depth = Some(carry.depth.map_or(left, |c| c.min(left)));
            }
        }
        if let Some(t) = c.max_delegation_ttl {
            carry.ttl = Some(carry.ttl.map_or(t, |c| c.min(t)));
        }
    }
    // The child as rule 4 reads it: the ttl bound alone (the mint's own
    // `expires_at` is no later, §6.2).
    let child = CapabilityToken {
        grants: Vec::new(),
        granter: crate::Granter::single(entity_hash::Hash::zero()),
        grantee: entity_hash::Hash::zero(),
        parent: None,
        minted_under: None,
        created_at,
        expires_at: carry.ttl.map(|t| created_at.saturating_add(t)),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    for (j, link) in chain.iter().enumerate() {
        // The peer sets the minted lifetime, so the ttl is measured on the
        // child's own fields (no clock read): `expires_at − created_at`.
        if !caveats_hold(link, &child, j as u64, None) {
            return Err(carry);
        }
    }
    Ok(carry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(caveats: Option<DelegationCaveats>) -> CapabilityToken {
        CapabilityToken {
            grants: Vec::new(),
            granter: crate::Granter::single(entity_hash::Hash::zero()),
            grantee: entity_hash::Hash::zero(),
            parent: None,
            minted_under: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: caveats,
            nonce: None,
        }
    }

    fn depth(d: u64) -> Option<DelegationCaveats> {
        Some(DelegationCaveats {
            no_delegation: None,
            max_delegation_depth: Some(d),
            max_delegation_ttl: None,
            unknown_keys: Vec::new(),
        })
    }

    /// CAVEAT-MINT-3: a leaf at `max_delegation_depth: 2` gives `1`; at `1`
    /// gives `0` (usable, not delegable). The two off-by-one candidates
    /// (`D − j` = 2 and `D − (j + 2)` = 0) both differ here.
    #[test]
    fn the_leafs_depth_less_one_hop() {
        assert_eq!(
            mint_caveats(&[link(depth(2)), link(None)], 7).map(|c| c.depth),
            Ok(Some(1))
        );
        assert_eq!(
            mint_caveats(&[link(depth(1)), link(None)], 7).map(|c| c.depth),
            Ok(Some(0))
        );
        // A leaf at 0 is exhausted: no child, so no mint.
        assert!(mint_caveats(&[link(depth(0)), link(None)], 7).is_err());
    }

    /// CAVEAT-MINT-5: a link ONE hop above the leaf at `2` gives `2 − 2 = 0`;
    /// at `1` the mint is refused (the minted authority would stand where its
    /// grandchild stands, §5.7's second diagram).
    #[test]
    fn an_ancestors_depth_less_its_hops() {
        let ok = mint_caveats(&[link(None), link(depth(2)), link(None)], 7);
        assert_eq!(ok.map(|c| c.depth), Ok(Some(0)));
        assert!(mint_caveats(&[link(None), link(depth(1)), link(None)], 7).is_err());
    }

    /// CAVEAT-MINT-1: `no_delegation` on the leaf refuses; on no link, nothing
    /// is carried.
    #[test]
    fn no_delegation_refuses_and_no_caveats_carry_nothing() {
        let nd = Some(DelegationCaveats {
            no_delegation: Some(true),
            max_delegation_depth: None,
            max_delegation_ttl: None,
            unknown_keys: Vec::new(),
        });
        assert!(mint_caveats(&[link(nd), link(None)], 7).is_err());
        let none = mint_caveats(&[link(None), link(None)], 7).unwrap();
        assert_eq!(none, MintCarry::default());
        assert_eq!(none.caveats(), None);
        assert_eq!(none.clamp_expiry(7, Some(100)), Some(100));
    }

    /// CAVEAT-MINT-4: the ttl clamps and is never refused, and is not carried.
    #[test]
    fn the_ttl_clamps_and_is_not_carried() {
        let ttl = Some(DelegationCaveats {
            no_delegation: None,
            max_delegation_depth: None,
            max_delegation_ttl: Some(60_000),
            unknown_keys: Vec::new(),
        });
        let carry = mint_caveats(&[link(ttl), link(None)], 1_000).unwrap();
        assert_eq!(carry.ttl, Some(60_000));
        assert_eq!(carry.caveats(), None, "the ttl is a clamp, not a carry");
        assert_eq!(carry.clamp_expiry(1_000, Some(3_601_000)), Some(61_000));
        assert_eq!(carry.clamp_expiry(1_000, None), Some(61_000));
        assert_eq!(carry.clamp_expiry(1_000, Some(5_000)), Some(5_000));
    }

    /// A caveat this peer cannot read on the leaf denies (`-K` K1: it denies
    /// every link delegated from it, and the minted authority is one).
    #[test]
    fn an_unread_caveat_denies() {
        let unread = Some(DelegationCaveats {
            no_delegation: None,
            max_delegation_depth: None,
            max_delegation_ttl: None,
            unknown_keys: vec!["max_widgets".into()],
        });
        assert!(mint_caveats(&[link(unread)], 7).is_err());
    }
}
