//! Core `-N` rule 4's `chain_of(presented)`: the chain a mint at a caller's
//! request reads its delegation caveats from (§6.2 *Mints at a caller's
//! request*, rule 4; `register`'s pseudocode; §4.4).
//!
//! The presented capability's chain, `[leaf, …, root]` (§5.5), resolved
//! through the request's view (`included`) and then the store; where a root
//! carries `minted_under` (STORED authority: a handler's grant, a policy
//! entry's link), the chain that names follows it — so stored authority is
//! bounded through the chain its `minted_under` names, which the minting peer
//! keeps (rule 3). No new field (`-N` N-g).

use std::collections::HashMap;

use entity_capability::{mint_caveats, CapabilityToken, MintCarry};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, StoreError};

/// The bound on the walk: a chain longer than this, or one that cycles, does
/// not resolve (and so refuses, never mints unbounded).
const MAX_MINT_CHAIN: usize = 64;

/// `chain_of(presented)`: `Ok(None)` when a link does not resolve or decode,
/// or the walk cycles — the caller refuses, never mints unbounded. `Err` is a
/// link this peer could not READ (`500 storage_error`), never *unresolvable*.
pub async fn mint_chain_of(
    presented: &CapabilityToken,
    included: &HashMap<Hash, Entity>,
    store: &dyn ContentStore,
) -> Result<Option<Vec<CapabilityToken>>, StoreError> {
    let mut chain = vec![presented.clone()];
    let mut seen: Vec<Hash> = Vec::new();
    let mut next = next_of(presented);
    while let Some(h) = next {
        if seen.contains(&h) || chain.len() > MAX_MINT_CHAIN {
            return Ok(None);
        }
        seen.push(h);
        // An entry carried under a key it does not hash to supplies nothing.
        let entity = match included.get(&h).filter(|e| e.content_hash == h) {
            Some(e) => e.clone(),
            None => match store.load(&h).await? {
                Some(e) => e,
                None => return Ok(None),
            },
        };
        let Ok(link) = CapabilityToken::from_entity(&entity) else {
            return Ok(None);
        };
        next = next_of(&link);
        chain.push(link);
    }
    Ok(Some(chain))
}

/// The link after `link` in `chain_of`: `parent` is §5.5's link; `minted_under` is followed only at
/// a root (rule 3: it is no chain link, and a presented link carrying it is refused at
/// presentation, B C-10).
fn next_of(link: &CapabilityToken) -> Option<Hash> {
    link.parent.or(link.minted_under)
}

/// [`entity_capability::mint_caveats`] over [`mint_chain_of`]`(presented)`:
/// `Ok(Ok(carry))` admits and gives what the minted authority carries;
/// `Ok(Err(carry))` is rule 4's refusal (`403 capability_denied`) — a chain
/// that does not resolve refuses as the rule refuses. The caller applies the
/// empty-grants exemption.
pub async fn mint_caveats_for(
    presented: &CapabilityToken,
    included: &HashMap<Hash, Entity>,
    store: &dyn ContentStore,
    created_at: u64,
) -> Result<Result<MintCarry, MintCarry>, StoreError> {
    Ok(match mint_chain_of(presented, included, store).await? {
        Some(chain) => mint_caveats(&chain, created_at),
        None => Err(MintCarry::default()),
    })
}

/// Rule 4's refusal, one statement for every mint site: **`403
/// capability_denied`** — the chain step's code (§5.5's unannotated `DENY`,
/// §5.2a), never `scope_exceeds_authority`, whose cause is an ask wider than
/// the capability. Here the ask may be narrow and covered: what forbids the
/// mint is the chain (`-N` §2 item 7).
pub fn mint_caveat_refusal(op: &str) -> crate::HandlerResult {
    crate::HandlerResult::error(
        crate::STATUS_FORBIDDEN,
        crate::error_entity(
            "capability_denied",
            &format!(
                "{op}: a delegation caveat of the presented chain forbids this mint — \
                 no_delegation, an exhausted max_delegation_depth, a caveat this peer \
                 cannot read, or a chain that does not resolve (§6.2 Mints at a \
                 caller's request, rule 4; §5.7 mint_caveats)"
            ),
        ),
    )
}
