//! A peer's description of itself in its own tree (core §3.13's `system/peer/self/*`).

/// ⭐ **Where a peer names itself — `/{peer}/system/peer/self/alias`** (core `PROPOSAL-POST-0.8.5-A`,
/// DRAFT 1, §1; arch `-22-h`): core's `system/peer/alias` `{name, peer_id}` with `peer_id` the peer. Here
/// because two crates meet on it: the reader and writer (`entity_sdk_feed::profile`), and the share policy
/// that grants every admitted peer `get` on it (`entity_sdk_files::share::policy`).
pub fn self_alias_path(peer_id: &str) -> String {
    format!("/{peer_id}/system/peer/self/alias") // = entity_sdk_feed::profile::PROFILE_REL
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_self_alias_is_beside_the_peers_self_status() {
        assert_eq!(
            super::self_alias_path("2KAbc"),
            "/2KAbc/system/peer/self/alias"
        );
    }
}
