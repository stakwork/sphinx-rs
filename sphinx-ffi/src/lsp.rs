//! The LSP's keys as the core saved them from its register answers
//! (stakwork/sphinx `docs/lsp-key-migration.md`). When the LSP moves to a
//! new key, the core swaps the saved one and keeps the ones it used before.
//! An invoice whose payee is any of them was made by this account's own
//! LSP. The account's own route hint (`my_contact_info`) can name an older
//! key until the cutoff, so it is no guide to the LSP's node.

use crate::{Result, SphinxError};
use std::collections::BTreeMap;

// the core's state keys (`bindings::state::GlobalKey`): 33 bytes each
const SERVER_PUBKEY: &str = "server_pubkey";
const PREVIOUS_SERVER_PUBKEYS: &str = "previous_server_pubkeys";

/// The LSP's node key now, then each key it used before, in hex. Empty
/// before the first register answer.
pub fn lsp_pubkeys(full_state: Vec<u8>) -> Result<Vec<String>> {
    if full_state.is_empty() {
        return Ok(Vec::new());
    }
    let state: BTreeMap<String, Vec<u8>> = rmp_utils::deserialize_simple_state_map(&full_state)
        .map_err(|e| SphinxError::BadState { r: format!("lsp_pubkeys: {}", e) })?;
    let Some(now) = state.get(SERVER_PUBKEY).filter(|k| k.len() == 33) else {
        return Ok(Vec::new());
    };
    let mut keys = vec![hex::encode(now)];
    if let Some(before) = state.get(PREVIOUS_SERVER_PUBKEYS) {
        for k in before.chunks_exact(33).map(hex::encode) {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
    }
    Ok(keys)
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
        assert!(lsp_pubkeys(st.clone()).unwrap().is_empty(), "not registered yet");
        let st = register(
            &st,
            serde_json::json!({"scid": "7", "server_pubkey": old, "blockheight": 1, "child_idx": 0}),
        );
        assert_eq!(lsp_pubkeys(st.clone()).unwrap(), vec![old.clone()]);
        // the LSP moved: the core swaps the saved key, and the account's
        // own hint keeps the old one until the cutoff
        let st = register(
            &st,
            serde_json::json!({
                "scid": "7", "server_pubkey": new, "blockheight": 1, "child_idx": 0,
                "previous_server_pubkeys": [old], "route_hint_pubkey": old,
            }),
        );
        assert_eq!(lsp_pubkeys(st).unwrap(), vec![new, old]);
    }

    #[test]
    fn no_state() {
        assert!(lsp_pubkeys(Vec::new()).unwrap().is_empty());
    }
}
