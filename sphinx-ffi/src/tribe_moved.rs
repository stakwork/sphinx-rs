//! A tribe's move to a new key (stakwork/sphinx `docs/lsp-key-migration.md`
//! item 5). The tribes server tells each member with a `TribeMoved` notice
//! (type 39) from the old key. With its two signatures a notice never fits
//! one message, so it comes as Chunk fragments, which `chunk::handle_chunks`
//! puts back together. Here a whole notice goes to `bindings::move_tribe`,
//! the one way a move is taken. It never reaches the app as a message.
//!
//! The app gets each move in `RunReturn::tribe_moved` and re-files the chat
//! under the new key. Messages from the old key in the same batch come back
//! in `msgs` as usual, so the app stores them before it re-files.

use crate::auto::{Msg, RunReturn, TribeMove};
use crate::chunk::merge_state;
use crate::{Result, SphinxError};
use sphinx::bindings;
use sphinx::serde_json;
use std::collections::BTreeMap;

pub(crate) const TRIBE_MOVED_TYPE: u8 = 39;

/// Takes each whole `TribeMoved` in `rr.msgs` as a move, and drops it from
/// `msgs` whether or not the move is taken. `alias` goes on the ack.
pub(crate) fn take_tribe_moves(
    rr: RunReturn,
    seed: &str,
    unique_time: &str,
    full_state: &[u8],
    alias: &str,
) -> Result<RunReturn> {
    take_with(rr, full_state, |state, notice| {
        bindings::move_tribe(seed, unique_time, state, notice, alias)
            .map(RunReturn::from)
            .map_err(|e| e.to_string())
    })
}

fn take_with(
    mut rr: RunReturn,
    full_state: &[u8],
    mut move_tribe: impl FnMut(&[u8], &str) -> std::result::Result<RunReturn, String>,
) -> Result<RunReturn> {
    if !rr.msgs.iter().any(is_tribe_moved) {
        return Ok(rr);
    }
    let (notices, msgs): (Vec<Msg>, Vec<Msg>) = rr.msgs.drain(..).partition(is_tribe_moved);
    rr.msgs = msgs;
    for notice in notices.iter().filter_map(notice_json) {
        // the state as it stands with this call's changes, the moves before included
        let state = match &rr.state_mp {
            Some(delta) => merge_state(full_state, delta)?,
            None => full_state.to_vec(),
        };
        match move_tribe(&state, &notice) {
            Ok(moved) => add_move(&mut rr, moved)?,
            Err(e) => eprintln!("[tribe-moved] move not taken: {}", e),
        }
    }
    Ok(rr)
}

fn is_tribe_moved(m: &Msg) -> bool {
    m.r#type == Some(TRIBE_MOVED_TYPE)
}

/// The notice is the message's `content`. A message that is the notice
/// itself is read too.
fn notice_json(m: &Msg) -> Option<String> {
    let text = m.message.as_deref()?;
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    if v.get("old_pubkey").is_some() {
        return Some(text.to_string());
    }
    v.get("content")?.as_str().map(str::to_string)
}

fn add_move(rr: &mut RunReturn, moved: RunReturn) -> Result<()> {
    let mut state = to_map(rr.state_mp.as_deref())?;
    state.extend(to_map(moved.state_mp.as_deref())?);
    // a key the move deletes (the old contact) is never written back
    for k in &moved.state_to_delete {
        state.remove(k);
        if !rr.state_to_delete.contains(k) {
            rr.state_to_delete.push(k.clone());
        }
    }
    rr.state_mp = Some(rmp_utils::serialize_simple_state_map(&state).map_err(bad_state)?);
    rr.topics.extend(moved.topics);
    rr.payloads.extend(moved.payloads);
    rr.tribe_moved.extend(moved.tribe_moved);
    Ok(())
}

fn to_map(mp: Option<&[u8]>) -> Result<BTreeMap<String, Vec<u8>>> {
    match mp {
        Some(b) if !b.is_empty() => rmp_utils::deserialize_simple_state_map(b).map_err(bad_state),
        _ => Ok(BTreeMap::new()),
    }
}

fn bad_state(e: impl std::fmt::Display) -> SphinxError {
    SphinxError::BadState {
        r: format!("tribe move: {}", e),
    }
}

/// `{"from","to"}`, the core's `RunReturn::tribe_moved`.
pub(crate) fn parse_tribe_moved(json: Option<String>) -> Vec<TribeMove> {
    let Some(json) = json else { return Vec::new() };
    match serde_json::from_str::<TribeMove>(&json) {
        Ok(m) => vec![m],
        Err(e) => {
            eprintln!("[tribe-moved] unreadable tribe_moved {}: {}", json, e);
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto;
    use crate::chunk::{handle_chunks, ChunkMeta, CHUNK_TYPE};
    use sphinx::tribes::moved::TribeMoved;
    use sphinx::tribes::record::TribeRecord;
    use sphinx::tribes::Tribe;
    use sphinx::{PublicKey, Secp256k1, SecretKey};

    fn sk(n: u8) -> SecretKey {
        SecretKey::from_slice(&[n; 32]).unwrap()
    }
    fn pk(n: u8) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &sk(n))
    }
    fn empty() -> RunReturn {
        bindings::RunReturn::default().into()
    }
    fn msg(r#type: u8, message: &str) -> Msg {
        Msg {
            r#type: Some(r#type),
            message: Some(message.to_string()),
            sender: None,
            uuid: None,
            tag: None,
            index: None,
            msat: None,
            timestamp: None,
            sent_to: None,
            from_me: None,
            payment_hash: None,
            error: None,
        }
    }
    fn state(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let map: BTreeMap<String, Vec<u8>> =
            entries.iter().map(|(k, v)| (k.to_string(), v.to_vec())).collect();
        rmp_utils::serialize_simple_state_map(&map).unwrap()
    }
    // what an app does with a RunReturn's state
    fn apply(full: &[u8], rr: &RunReturn) -> Vec<u8> {
        let mut s = to_map(Some(full)).unwrap();
        s.extend(to_map(rr.state_mp.as_deref()).unwrap());
        for k in &rr.state_to_delete {
            s.remove(k);
        }
        rmp_utils::serialize_simple_state_map(&s).unwrap()
    }
    // as the tribes server sends it: Chunk fragments of original type 39
    fn fragments(msg_json: &str, size: usize) -> Vec<Msg> {
        let parts: Vec<&[u8]> = msg_json.as_bytes().chunks(size).collect();
        parts
            .iter()
            .enumerate()
            .map(|(i, part)| {
                let meta = ChunkMeta {
                    chunk_id: "ab".repeat(32),
                    chunk_index: i as u16,
                    total_chunks: parts.len() as u16,
                    original_msg_type: TRIBE_MOVED_TYPE,
                };
                let wrapped = serde_json::json!({
                    "content": std::str::from_utf8(part).unwrap(),
                    "metadata": serde_json::to_string(&meta).unwrap(),
                });
                msg(CHUNK_TYPE, &wrapped.to_string())
            })
            .collect()
    }

    fn a_move(from: &str, to: &str) -> RunReturn {
        let mut rr = empty();
        rr.state_mp = Some(state(&[(&format!("c/{}", to), b"new"), (&format!("moved/{}", from), b"to")]));
        rr.state_to_delete.push(format!("c/{}", from));
        rr.topics.push(format!("ack-{}", to));
        rr.payloads.push(vec![1]);
        rr.tribe_moved.push(TribeMove { from: from.into(), to: to.into() });
        rr
    }

    #[test]
    fn a_notice_goes_to_move_tribe_and_never_to_the_app() {
        let mut rr = empty();
        rr.msgs.push(msg(0, r#"{"content":"hello"}"#));
        rr.msgs.push(msg(TRIBE_MOVED_TYPE, r#"{"content":"{\"old_pubkey\":\"old\"}","date":5}"#));
        // the core's delta for this call names the old contact
        rr.state_mp = Some(state(&[("c/old", b"seen")]));
        let full = state(&[("c/old", b"before"), ("x", b"1")]);
        let mut seen = Vec::new();
        let rr = take_with(rr, &full, |s, notice| {
            seen.push((to_map(Some(s)).unwrap(), notice.to_string()));
            Ok(a_move("old", "new"))
        })
        .unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, r#"{"old_pubkey":"old"}"#, "the message's content");
        assert_eq!(seen[0].0.get("c/old").unwrap(), b"seen", "with this call's changes");
        assert_eq!(seen[0].0.get("x").unwrap(), b"1");
        assert_eq!(rr.msgs.len(), 1);
        assert_eq!(rr.msgs[0].r#type, Some(0));
        assert_eq!(rr.tribe_moved, vec![TribeMove { from: "old".into(), to: "new".into() }]);
        assert_eq!(rr.topics, vec!["ack-new".to_string()]);
        assert_eq!(rr.payloads.len(), 1);
        let delta = to_map(rr.state_mp.as_deref()).unwrap();
        assert!(!delta.contains_key("c/old"), "never written back");
        assert!(delta.contains_key("c/new"));
        assert!(rr.state_to_delete.contains(&"c/old".to_string()));
    }

    #[test]
    fn several_moves_in_one_batch() {
        let mut rr = empty();
        rr.msgs.push(msg(TRIBE_MOVED_TYPE, r#"{"old_pubkey":"a"}"#));
        rr.msgs.push(msg(TRIBE_MOVED_TYPE, r#"{"old_pubkey":"b"}"#));
        let mut n = 0;
        let rr = take_with(rr, &[], |s, notice| {
            n += 1;
            if n == 2 {
                // the second move sees the first one's state
                assert!(to_map(Some(s)).unwrap().contains_key("c/a2"));
                assert!(notice.contains("\"b\""));
                return Ok(a_move("b", "b2"));
            }
            Ok(a_move("a", "a2"))
        })
        .unwrap();
        assert_eq!(rr.tribe_moved.len(), 2);
        assert_eq!(rr.topics.len(), 2);
        assert!(rr.msgs.is_empty());
    }

    #[test]
    fn a_refused_move_is_dropped() {
        let mut rr = empty();
        rr.msgs.push(msg(TRIBE_MOVED_TYPE, r#"{"content":"{}"}"#));
        rr.msgs.push(msg(TRIBE_MOVED_TYPE, "not json"));
        let mut calls = 0;
        let rr = take_with(rr, &[], |_, _| {
            calls += 1;
            Err("no".into())
        })
        .unwrap();
        assert_eq!(calls, 1, "only a message with a notice in it");
        assert!(rr.msgs.is_empty());
        assert!(rr.tribe_moved.is_empty());
        assert!(rr.state_mp.is_none());
        assert!(rr.topics.is_empty());
    }

    // An account in a tribe on the old key gets the notice as Chunk
    // fragments; handle_chunks puts it back together and the core takes the
    // move. Only a notice the tribe-move key signed is taken.
    // cargo test --lib tribe_moved -- --nocapture
    fn account_in_a_tribe(lsp: &PublicKey, move_key: &PublicKey, old: &PublicKey) -> (String, Vec<u8>) {
        let seed = hex::encode([1u8; 32]);
        let mut st = apply(&[], &auto::set_network("regtest".into()).unwrap());
        st = apply(&st, &auto::set_device("dev".into()).unwrap());
        let register = serde_json::json!({
            "scid": "7",
            "server_pubkey": lsp.to_string(),
            "blockheight": 100,
            "child_idx": 0,
            "tribe_move_pubkey": move_key.to_string(),
        });
        let rr = auto::handle(
            "x/me/0/res/dev/register".into(),
            register.to_string().into_bytes(),
            seed.clone(),
            "1000".into(),
            st.clone(),
            "me".into(),
            "".into(),
        )
        .unwrap();
        st = apply(&st, &rr);
        let rr = auto::join_tribe(
            seed.clone(),
            "1001".into(),
            st.clone(),
            old.to_string(),
            format!("{}_8", lsp),
            "me".into(),
            3000,
            false,
        )
        .unwrap();
        st = apply(&st, &rr);
        assert!(auto::get_contact(st.clone(), old.to_string()).is_ok());
        (seed, st)
    }

    fn notice(move_secret: &SecretKey) -> String {
        let record = TribeRecord::new(
            Tribe {
                pubkey: Some(pk(5)),
                route_hint: Some(format!("{}_9", pk(2))),
                name: "t".into(),
                ..Default::default()
            },
            None,
        )
        .sign(&sk(5))
        .unwrap();
        let notice = TribeMoved::sign(&sk(4), record, move_secret).unwrap();
        serde_json::json!({ "content": serde_json::to_string(&notice).unwrap() }).to_string()
    }

    #[test]
    fn a_notice_in_fragments_moves_the_tribe() {
        let (old, new) = (pk(4), pk(5));
        let (seed, st) = account_in_a_tribe(&pk(2), &pk(3), &old);
        let mut rr = empty();
        rr.msgs = fragments(&notice(&sk(3)), 400);
        assert!(rr.msgs.len() > 1);
        let rr = handle_chunks(rr, &st, &seed).unwrap();
        let rr = take_tribe_moves(rr, &seed, "1002", &st, "me").unwrap();
        assert!(rr.msgs.is_empty(), "never shown");
        assert_eq!(
            rr.tribe_moved,
            vec![TribeMove { from: old.to_string(), to: new.to_string() }]
        );
        assert_eq!(rr.topics.len(), 1, "the ack");
        let st = apply(&st, &rr);
        assert!(auto::get_contact(st.clone(), old.to_string()).is_err());
        let c = auto::get_contact(st.clone(), new.to_string()).unwrap();
        assert!(c.contains(&format!("{}", 9)), "on the new route: {}", c);
        assert!(
            !to_map(Some(&st)).unwrap().keys().any(|k| k.starts_with("chunkbuf_")),
            "no buffer left"
        );
    }

    #[test]
    fn a_notice_the_move_key_did_not_sign_is_dropped() {
        let old = pk(4);
        let (seed, st) = account_in_a_tribe(&pk(2), &pk(3), &old);
        let mut rr = empty();
        rr.msgs = fragments(&notice(&sk(6)), 400);
        let rr = handle_chunks(rr, &st, &seed).unwrap();
        let rr = take_tribe_moves(rr, &seed, "1002", &st, "me").unwrap();
        assert!(rr.msgs.is_empty());
        assert!(rr.tribe_moved.is_empty());
        assert!(rr.topics.is_empty());
        let st = apply(&st, &rr);
        assert!(auto::get_contact(st, old.to_string()).is_ok());
    }

    #[test]
    fn move_tribe_takes_a_whole_notice() {
        let (old, new) = (pk(4), pk(5));
        let (seed, st) = account_in_a_tribe(&pk(2), &pk(3), &old);
        let whole: serde_json::Value = serde_json::from_str(&notice(&sk(3))).unwrap();
        let rr = auto::move_tribe(
            seed,
            "1002".into(),
            st,
            whole["content"].as_str().unwrap().into(),
            "me".into(),
        )
        .unwrap();
        assert_eq!(
            rr.tribe_moved,
            vec![TribeMove { from: old.to_string(), to: new.to_string() }]
        );
    }
}
