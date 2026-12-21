//! The LSP's node key as the core saved it from its register answers
//! (stakwork/sphinx `docs/lsp-key-migration.md`). When the LSP moves to a new
//! key, the core swaps the saved one. An invoice whose payee is this key was
//! made by the account's own LSP; one naming a key it used before was not:
//! the LSP takes only its current key as its own, and an old one may be
//! stolen. The account's own route hint (`my_contact_info`) can name an older
//! key until the cutoff, so it is no guide to the LSP's node.

use crate::{Result, SphinxError};
use std::collections::BTreeMap;

// the core's state key (`bindings::state::GlobalKey::ServerPubkey`): 33 bytes
const SERVER_PUBKEY: &str = "server_pubkey";

/// The LSP's node key now, in hex. None before the first register answer.
pub fn lsp_pubkey(full_state: Vec<u8>) -> Result<Option<String>> {
    if full_state.is_empty() {
        return Ok(None);
    }
    let state: BTreeMap<String, Vec<u8>> = rmp_utils::deserialize_simple_state_map(&full_state)
        .map_err(|e| SphinxError::BadState { r: format!("lsp_pubkey: {}", e) })?;
    Ok(state.get(SERVER_PUBKEY).filter(|k| k.len() == 33).map(hex::encode))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto;
    use sphinx::serde_json;
    use sphinx::{PublicKey, Secp256k1, SecretKey};

    fn pk(n: u8) -> String {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[n; 32]).unwrap())
            .to_string()
    }
    fn apply(full: &[u8], rr: &auto::RunReturn) -> Vec<u8> {
        let mut s: BTreeMap<String, Vec<u8>> = if full.is_empty() {
            BTreeMap::new()
        } else {
            rmp_utils::deserialize_simple_state_map(full).unwrap()
        };
        if let Some(mp) = &rr.state_mp {
            s.extend(rmp_utils::deserialize_simple_state_map(mp).unwrap());
        }
        for k in &rr.state_to_delete {
            s.remove(k);
        }
        rmp_utils::serialize_simple_state_map(&s).unwrap()
    }
    fn register(st: &[u8], answer: serde_json::Value) -> Vec<u8> {
        let rr = auto::handle(
            "x/me/0/res/dev/register".into(),
            answer.to_string().into_bytes(),
            hex::encode([1u8; 32]),
            "1000".into(),
            st.to_vec(),
            "me".into(),
            "".into(),
        )
        .unwrap();
        apply(st, &rr)
    }

    // cargo test --lib lsp -- --nocapture
    #[test]
    fn follows_the_core_through_a_move() {
        let (old, new) = (pk(2), pk(3));
        let st = apply(&[], &auto::set_network("regtest".into()).unwrap());
        assert_eq!(lsp_pubkey(st.clone()).unwrap(), None, "not registered yet");
        let st = register(
            &st,
            serde_json::json!({"scid": "7", "server_pubkey": old, "blockheight": 1, "child_idx": 0}),
        );
        assert_eq!(lsp_pubkey(st.clone()).unwrap(), Some(old.clone()));
        // the LSP moved: the core swaps the saved key, and the account's
        // own hint keeps the old one until the cutoff
        let st = register(
            &st,
            serde_json::json!({
                "scid": "7", "server_pubkey": new, "blockheight": 1, "child_idx": 0,
                "previous_server_pubkeys": [old], "route_hint_pubkey": old,
            }),
        );
        assert_eq!(lsp_pubkey(st).unwrap(), Some(new));
    }

    #[test]
    fn no_state() {
        assert_eq!(lsp_pubkey(Vec::new()).unwrap(), None);
    }
}
