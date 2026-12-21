use crate::chunk;
use crate::tribe_moved;
use crate::{Result, SphinxError};
use sphinx::bindings;
use sphinx::serde_json;

pub struct Msg {
    pub r#type: Option<u8>,
    pub message: Option<String>,
    pub sender: Option<String>,
    pub uuid: Option<String>,
    pub tag: Option<String>,
    pub index: Option<String>,
    pub msat: Option<u64>,
    pub timestamp: Option<u64>,
    pub sent_to: Option<String>,
    pub from_me: Option<bool>,
    pub payment_hash: Option<String>,
    pub error: Option<String>,
}

pub struct ParsedInvite {
    pub code: String,
    pub inviter_contact_info: Option<String>,
    pub inviter_alias: Option<String>,
    pub initial_tribe: Option<String>,
    pub lsp_host: Option<String>,
}

pub struct RunReturn {
    pub msgs: Vec<Msg>,
    pub msgs_total: Option<u64>,
    pub msgs_counts: Option<String>,
    pub subscription_topics: Vec<String>,
    pub settle_topic: Option<String>,
    pub settle_payload: Option<Vec<u8>>,
    pub asyncpay_topic: Option<String>,
    pub asyncpay_payload: Option<Vec<u8>>,
    pub register_topic: Option<String>,
    pub register_payload: Option<Vec<u8>>,
    pub topics: Vec<String>,
    pub payloads: Vec<Vec<u8>>,
    pub state_mp: Option<Vec<u8>>,
    pub state_to_delete: Vec<String>,
    pub new_balance: Option<u64>,
    pub my_contact_info: Option<String>,
    pub sent_status: Option<String>,
    pub settled_status: Option<String>,
    pub asyncpay_tag: Option<String>,
    pub register_response: Option<String>,
    pub error: Option<String>,
    pub new_tribe: Option<String>,
    pub tribe_members: Option<String>,
    pub new_invite: Option<String>,
    pub inviter_contact_info: Option<String>,
    pub inviter_alias: Option<String>,
    pub initial_tribe: Option<String>,
    pub lsp_host: Option<String>,
    pub invoice: Option<String>,
    pub route: Option<String>,
    pub node: Option<String>,
    pub last_read: Option<String>,
    pub mute_levels: Option<String>,
    pub payments: Option<String>,
    pub payments_total: Option<u64>,
    pub tags: Option<String>,
    pub deleted_msgs: Option<String>,
    pub new_child_idx: Option<u64>,
    pub ping: Option<String>,
    /// Each tribe that moved to a new key in this call: the app re-files the
    /// chat from `from` to `to` (`tribe_moved.rs`).
    pub tribe_moved: Vec<TribeMove>,
}

#[derive(serde::Deserialize, Debug, Clone, PartialEq)]
pub struct TribeMove {
    pub from: String,
    pub to: String,
}

pub fn set_network(net: String) -> Result<RunReturn> {
    Ok(bindings::set_network(&net)
        .map_err(|e| SphinxError::SetNetworkFailed { r: e.to_string() })?
        .into())
}

pub fn set_device(dev: String) -> Result<RunReturn> {
    Ok(bindings::set_device(&dev)
        .map_err(|e| SphinxError::SetNetworkFailed { r: e.to_string() })?
        .into())
}

pub fn set_blockheight(bh: u32) -> Result<RunReturn> {
    Ok(bindings::set_blockheight(bh)
        .map_err(|e| SphinxError::SetBlockheightFailed { r: e.to_string() })?
        .into())
}

pub fn get_blockheight(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
) -> Result<RunReturn> {
    Ok(bindings::get_blockheight(&seed, &unique_time, &full_state)
        .map_err(|e| SphinxError::SetBlockheightFailed { r: e.to_string() })?
        .into())
}

pub fn get_default_tribe_server(full_state: Vec<u8>) -> Result<String> {
    let ns = bindings::get_default_tribe_server(&full_state)
        .map_err(|e| SphinxError::ParseStateFailed { r: e.to_string() })?;
    Ok(ns.to_string())
}

pub fn add_contact(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    to_pubkey: String,
    route_hint: String,
    my_alias: String,
    my_img: String,
    amt_msat: u64,
    invite_code: Option<String>,
    their_alias: Option<String>,
) -> Result<RunReturn> {
    Ok(bindings::add_contact(
        &seed,
        &unique_time,
        &full_state,
        &to_pubkey,
        &route_hint,
        &my_alias,
        &my_img_opt(&my_img),
        amt_msat,
        invite_code.as_deref(),
        &their_alias.as_deref(),
    )
    .map_err(|e| SphinxError::AddContactFailed { r: e.to_string() })?
    .into())
}

pub fn get_contact(full_state: Vec<u8>, contact_pubkey: String) -> Result<String> {
    let c = bindings::get_contact(&full_state, &contact_pubkey).map_err(|_| {
        SphinxError::GetContactFailed {
            r: format!("get_contact failed for pubkey: {}", &contact_pubkey),
        }
    })?;
    let json = serde_json::to_string(&c).map_err(|_| SphinxError::GetContactFailed {
        r: format!("get_contact serialization failed"),
    })?;
    Ok(json)
}

pub fn list_contacts(full_state: Vec<u8>) -> Result<String> {
    let cs = bindings::list_contacts(&full_state).map_err(|_| SphinxError::GetContactFailed {
        r: format!("list_contacts failed"),
    })?;
    let json = serde_json::to_string(&cs).map_err(|_| SphinxError::GetContactFailed {
        r: format!("list_contacts serialization failed"),
    })?;
    Ok(json)
}

pub fn contact_pubkey_by_child_index(full_state: Vec<u8>, child_idx: u64) -> Result<String> {
    Ok(
        bindings::contact_pubkey_by_child_index(&full_state, child_idx).map_err(|e| {
            SphinxError::GetContactFailed {
                r: format!("contact_pubkey_by_child_index failed: {:?}", e),
            }
        })?,
    )
}

pub fn contact_pubkey_by_encrypted_child(
    seed: String,
    full_state: Vec<u8>,
    child: String,
) -> Result<String> {
    Ok(
        bindings::contact_pubkey_by_encrypted_child(&seed, &full_state, &child).map_err(|e| {
            SphinxError::GetContactFailed {
                r: format!("contact_pubkey_by_encrypted_child failed: {:?}", e),
            }
        })?,
    )
}

pub fn get_tribe_management_topic(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
) -> Result<String> {
    Ok(
        bindings::get_tribe_management_topic(&seed, &unique_time, &full_state)
            .map_err(|e| SphinxError::HandleFailed { r: e.to_string() })?,
    )
}

pub fn initial_setup(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    device: String,
    code: Option<String>,
) -> Result<RunReturn> {
    Ok(
        bindings::initial_setup(&seed, &unique_time, &full_state, &device, code)
            .map_err(|e| SphinxError::HandleFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn fetch_msgs(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    last_msg_idx: u64,
    limit: Option<u32>,
) -> Result<RunReturn> {
    let rr: RunReturn =
        bindings::fetch_msgs(&seed, &unique_time, &full_state, last_msg_idx, limit)
            .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
            .into();
    let rr = chunk::handle_chunks(rr, &full_state, &seed)?;
    // a batch has no alias for the ack
    tribe_moved::take_tribe_moves(rr, &seed, &unique_time, &full_state, "")
}

pub fn ping_done(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    ping_ts: u64,
) -> Result<RunReturn> {
    Ok(
        bindings::ping_done(&seed, &unique_time, &full_state, ping_ts)
            .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn fetch_pings(seed: String, unique_time: String, full_state: Vec<u8>) -> Result<RunReturn> {
    Ok(bindings::fetch_pings(&seed, &unique_time, &full_state)
        .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
        .into())
}

pub fn handle(
    topic: String,
    payload: Vec<u8>,
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    my_alias: String,
    my_img: String,
) -> Result<RunReturn> {
    let rr: RunReturn = bindings::handle(
        &topic,
        &payload,
        &seed,
        &unique_time,
        &full_state,
        &my_alias,
        &my_img_opt(&my_img),
    )
    .map_err(|e| SphinxError::HandleFailed { r: e.to_string() })?
    .into();
    let rr = chunk::handle_chunks(rr, &full_state, &seed)?;
    let rr = tribe_moved::take_tribe_moves(rr, &seed, &unique_time, &full_state, &my_alias)?;

    eprintln!(
        "[handle-trace] msgs_len={} rr.error={:?}",
        rr.msgs.len(),
        rr.error
    );
    for (i, m) in rr.msgs.iter().enumerate() {
        let tag = if m.r#type == Some(29) {
            "[boost-trace]"
        } else {
            "[handle-trace]"
        };
        eprintln!(
            "{} idx={} type={:?} uuid={:?} from_me={:?} sent_to={:?} msg_error={:?} has_content={}",
            tag, i, m.r#type, m.uuid, m.from_me, m.sent_to, m.error, m.message.is_some()
        );
        if m.r#type.is_none() && m.message.is_some() {
            eprintln!(
                "[handle-trace] ANOMALY idx={} type=None but message present (parse fallback path?)",
                i
            );
        }
        if m.uuid.is_none() {
            eprintln!("[handle-trace] ANOMALY idx={} missing uuid", i);
        }
    }

    Ok(rr)
}

pub fn send(
    seed: String,
    unique_time: String,
    to: String,
    msg_type: u8,
    msg_json: String,
    full_state: Vec<u8>,
    my_alias: String,
    my_img: String,
    amt_msat: u64,
    is_tribe: bool,
) -> Result<RunReturn> {
    // Whole-message wire-limit check: if the full msg_json would overflow the wire
    // limit after the sphinx crate's create_onion() adds its onion-wrap overhead
    // (sender pubkey, route_hint, contact_pubkey, alias, photo_url), split into chunks.
    // The effective limit is dynamic per-message: MAX_MSG_LEN minus fixed protocol
    // overhead, route-hint allowance, and the sender's real identity byte cost.
    // See chunk::should_chunk_for_send() for the full accounting and known residual gaps.
    // NOTE: FFI stdout/stderr is not reliably surfaced on iOS/Android host apps —
    // the diagnostic below is a best-effort dev log only.
    if chunk::should_chunk_for_send(msg_json.len(), &my_alias, &my_img) {
        eprintln!(
            "[sphinx-ffi] send: chunking triggered msg_json_len={} alias_len={} img_len={}",
            msg_json.len(),
            my_alias.len(),
            my_img.len(),
        );
        return chunk::split_and_send(
            &seed,
            &unique_time,
            &to,
            msg_type,
            &msg_json,
            full_state,
            &my_alias,
            &my_img_opt(&my_img),
            amt_msat,
            is_tribe,
        );
    }
    Ok(bindings::send(
        &seed,
        &unique_time,
        &to,
        msg_type,
        &msg_json,
        &full_state,
        &my_alias,
        &my_img_opt(&my_img),
        amt_msat,
        is_tribe,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn keysend(
    seed: String,
    unique_time: String,
    to: String,
    full_state: Vec<u8>,
    amt_msat: u64,
    data: Option<Vec<u8>>,
    route_hint: Option<String>,
) -> Result<RunReturn> {
    Ok(bindings::keysend(
        &seed,
        &unique_time,
        &to,
        &full_state,
        amt_msat,
        data,
        route_hint,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn pay(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    bolt11: String,
) -> Result<RunReturn> {
    Ok(bindings::pay(&seed, &unique_time, &full_state, &bolt11)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
        .into())
}

fn my_img_opt(my_img: &str) -> Option<&str> {
    match my_img {
        "" => None,
        _ => Some(my_img),
    }
}

pub fn make_media_token(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    host: String,
    muid: String,
    to: String,
    exp: u32,
) -> Result<String> {
    Ok(
        bindings::make_media_token(&seed, &unique_time, &full_state, &host, &muid, &to, exp)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn make_media_token_with_meta(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    host: String,
    muid: String,
    to: String,
    exp: u32,
    meta: String,
) -> Result<String> {
    Ok(bindings::make_media_token_with_meta(
        &seed,
        &unique_time,
        &full_state,
        &host,
        &muid,
        &to,
        exp,
        &meta,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn make_media_token_with_price(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    host: String,
    muid: String,
    to: String,
    exp: u32,
    price: u64,
) -> Result<String> {
    Ok(bindings::make_media_token_with_price(
        &seed,
        &unique_time,
        &full_state,
        &host,
        &muid,
        &to,
        exp,
        price,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn request_invoice(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    amt_msat: u64,
    description: Option<String>,
) -> Result<RunReturn> {
    Ok(
        bindings::request_invoice(&seed, &unique_time, &full_state, amt_msat, description)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn make_invoice(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    amt_msat: u64,
    description: String,
) -> Result<RunReturn> {
    Ok(
        bindings::make_invoice(&seed, &unique_time, &full_state, amt_msat, &description)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn pay_invoice(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    bolt11: String,
    overpay_msat: Option<u64>,
) -> Result<RunReturn> {
    Ok(bindings::pay_invoice(
        &seed,
        &unique_time,
        &full_state,
        &bolt11,
        overpay_msat,
        None,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn pay_contact_invoice(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    bolt11: String,
    my_alias: String,
    my_img: String,
    is_tribe: bool,
) -> Result<RunReturn> {
    Ok(bindings::pay_contact_invoice(
        &seed,
        &unique_time,
        &full_state,
        &bolt11,
        &my_alias,
        &my_img_opt(&my_img),
        is_tribe,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn payment_hash_from_invoice(bolt11: String) -> Result<String> {
    Ok(bindings::payment_hash_from_invoice(&bolt11)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?)
}

pub fn parse_invoice(bolt11: String) -> Result<String> {
    Ok(bindings::parse_invoice(&bolt11)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
        .into())
}

pub fn create_tribe(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tribe_server_pubkey: String,
    tribe_json: String,
) -> Result<RunReturn> {
    Ok(bindings::create_tribe(
        &seed,
        &unique_time,
        &full_state,
        &tribe_server_pubkey,
        &tribe_json,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn update_tribe(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tribe_server_pubkey: String,
    tribe_json: String,
) -> Result<RunReturn> {
    Ok(bindings::update_tribe(
        &seed,
        &unique_time,
        &full_state,
        &tribe_server_pubkey,
        &tribe_json,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn delete_tribe(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tribe_server_pubkey: String,
    tribe_pubkey: String,
) -> Result<RunReturn> {
    Ok(bindings::delete_tribe(
        &seed,
        &unique_time,
        &full_state,
        &tribe_server_pubkey,
        &tribe_pubkey,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

/// The tribe owner marks a member (`on: true`) or unmarks them (`on: false`).
/// While marked, the tribe server sends that member a `SentBy` message
/// (type 38) after each message it forwards, naming who sent it
/// (stakwork/sphinx docs/tribe-sender-identity.md §3). Sent as a
/// `TribeCmd::ShowSenders` on the tribe server's MQTT topic, like
/// `update_tribe`; answered with the member list. Peel uses this form.
pub fn show_senders(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tribe_server_pubkey: String,
    tribe_pubkey: String,
    member_pubkey: String,
    on: bool,
) -> Result<RunReturn> {
    Ok(bindings::show_senders(
        &seed,
        &unique_time,
        &full_state,
        &tribe_server_pubkey,
        &tribe_pubkey,
        &member_pubkey,
        on,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

/// `show_senders` as an onion (`MsgType::TribeCmd`, type 36) to the tribe's
/// key, paying `amt_msat` like a tribe message, from the child this account
/// has for the tribe; the server answers with a `TribeRes` onion. For a
/// client on the onion command path; Peel calls `show_senders`.
pub fn show_senders_onion(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tribe_pubkey: String,
    member_pubkey: String,
    on: bool,
    amt_msat: u64,
    alias: String,
) -> Result<RunReturn> {
    Ok(bindings::show_senders_onion(
        &seed,
        &unique_time,
        &full_state,
        &tribe_pubkey,
        &member_pubkey,
        on,
        amt_msat,
        &alias,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

/// Pin (or unpin, when `pin` is `None` or empty) a message in a tribe as an
/// onion (`MsgType::TribeCmd`, type 36) to the tribe's key (`TribeCmd::Pin`),
/// paying `amt_msat` like a tribe message. Works for the tribe's owner, or for
/// any confirmed active member when `allow_anyone_pin` is enabled on the tribe.
pub fn pin_message_onion(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tribe_pubkey: String,
    pin: Option<String>,
    amt_msat: u64,
    alias: String,
) -> Result<RunReturn> {
    Ok(bindings::pin_message_onion(
        &seed,
        &unique_time,
        &full_state,
        &tribe_pubkey,
        pin,
        amt_msat,
        &alias,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn join_tribe(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tribe_pubkey: String,
    tribe_route_hint: String,
    alias: String,
    amt_msat: u64,
    is_private: bool,
) -> Result<RunReturn> {
    Ok(bindings::join_tribe(
        &seed,
        &unique_time,
        &full_state,
        &tribe_pubkey,
        &tribe_route_hint,
        &alias,
        amt_msat,
        is_private,
    )
    .map_err(|e| SphinxError::HandleFailed { r: e.to_string() })?
    .into())
}

/// Takes a tribe's move to a new key from a whole `TribeMoved` notice
/// (`notice_json`), such as `GET /tribes/<old key>` answers with. A notice
/// that comes as Chunk fragments is taken by `handle` and the fetches
/// themselves. The answer's `tribe_moved` names the old and new key.
pub fn move_tribe(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    notice_json: String,
    alias: String,
) -> Result<RunReturn> {
    Ok(
        bindings::move_tribe(&seed, &unique_time, &full_state, &notice_json, &alias)
            .map_err(|e| SphinxError::HandleFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn list_tribe_members(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tribe_server_pubkey: String,
    tribe_pubkey: String,
) -> Result<RunReturn> {
    Ok(bindings::list_tribe_members(
        &seed,
        &unique_time,
        &full_state,
        &tribe_server_pubkey,
        &tribe_pubkey,
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn make_invite(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    host: String,
    amt_msat: u64,
    my_alias: String,
    tribe_host: Option<String>,
    tribe_pubkey: Option<String>,
    inviter_pubkey: Option<String>,
    inviter_route_hint: Option<String>,
) -> Result<RunReturn> {
    Ok(bindings::make_invite(
        &seed,
        &unique_time,
        &full_state,
        &host,
        amt_msat,
        &my_alias,
        tribe_host.as_deref(),
        tribe_pubkey.as_deref(),
        inviter_pubkey.as_deref(),
        inviter_route_hint.as_deref(),
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

/// `make_invite`, with the link in `new_invite` as a Peel link
/// (`peel://join?action=i&…`). `parse_invite`, `code_from_invite` and
/// `process_invite` read either.
pub fn make_peel_invite(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    host: String,
    amt_msat: u64,
    my_alias: String,
    tribe_host: Option<String>,
    tribe_pubkey: Option<String>,
    inviter_pubkey: Option<String>,
    inviter_route_hint: Option<String>,
) -> Result<RunReturn> {
    Ok(bindings::make_peel_invite(
        &seed,
        &unique_time,
        &full_state,
        &host,
        amt_msat,
        &my_alias,
        tribe_host.as_deref(),
        tribe_pubkey.as_deref(),
        inviter_pubkey.as_deref(),
        inviter_route_hint.as_deref(),
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn process_invite(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    invite_qr: String,
) -> Result<RunReturn> {
    Ok(
        bindings::process_invite(&seed, &unique_time, &full_state, &invite_qr)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn parse_invite(invite_qr: String) -> Result<ParsedInvite> {
    Ok(bindings::parse_invite(&invite_qr)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
        .into())
}

pub fn code_from_invite(invite_qr: String) -> Result<String> {
    Ok(bindings::code_from_invite(&invite_qr)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?)
}

pub fn cancel_invite(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    invite_code: String,
) -> Result<RunReturn> {
    Ok(
        bindings::cancel_invite(&seed, &unique_time, &full_state, &invite_code)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn read(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    pubkey: String,
    msg_idx: u64,
) -> Result<RunReturn> {
    Ok(
        bindings::read(&seed, &unique_time, &full_state, &pubkey, msg_idx)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn get_reads(seed: String, unique_time: String, full_state: Vec<u8>) -> Result<RunReturn> {
    Ok(bindings::get_reads(&seed, &unique_time, &full_state)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
        .into())
}

pub fn mute(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    pubkey: String,
    mute_level: u8,
) -> Result<RunReturn> {
    Ok(
        bindings::mute(&seed, &unique_time, &full_state, &pubkey, mute_level)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn get_mutes(seed: String, unique_time: String, full_state: Vec<u8>) -> Result<RunReturn> {
    Ok(bindings::get_mutes(&seed, &unique_time, &full_state)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
        .into())
}

pub fn decrypt_child_index(encrypted_child: String, push_key: String) -> Result<u64> {
    Ok(
        bindings::decode_encrypted_child_idx(&encrypted_child, &push_key)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn set_push_token(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    push_token: String,
    push_key: String,
) -> Result<RunReturn> {
    Ok(
        bindings::set_push_token(&seed, &unique_time, &full_state, &push_token, &push_key)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn set_push_token_for_app(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    push_token: String,
    push_key: String,
    app_id: Option<String>,
    push_environment: Option<String>,
) -> Result<RunReturn> {
    Ok(bindings::set_push_token_for_app(
        &seed,
        &unique_time,
        &full_state,
        &push_token,
        &push_key,
        app_id.as_deref(),
        push_environment.as_deref(),
    )
    .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
    .into())
}

pub fn set_active(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    active: bool,
    ttl_secs: Option<u64>,
) -> Result<RunReturn> {
    Ok(
        bindings::set_active(&seed, &unique_time, &full_state, active, ttl_secs)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn read_all(seed: String, unique_time: String, full_state: Vec<u8>) -> Result<RunReturn> {
    Ok(bindings::read_all(&seed, &unique_time, &full_state)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
        .into())
}

pub fn unregister_push_token_for_app(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    app_id: String,
) -> Result<RunReturn> {
    Ok(
        bindings::unregister_push_token_for_app(&seed, &unique_time, &full_state, &app_id)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn get_msgs_counts(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
) -> Result<RunReturn> {
    Ok(bindings::get_msgs_counts(&seed, &unique_time, &full_state)
        .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
        .into())
}

pub fn fetch_msgs_batch(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    last_msg_idx: u64,
    limit: Option<u32>,
    reverse: Option<bool>,
) -> Result<RunReturn> {
    let rr: RunReturn = bindings::fetch_msgs_batch(
        &seed,
        &unique_time,
        &full_state,
        last_msg_idx,
        limit,
        reverse,
    )
    .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
    .into();
    let rr = chunk::handle_chunks(rr, &full_state, &seed)?;
    // a batch has no alias for the ack
    tribe_moved::take_tribe_moves(rr, &seed, &unique_time, &full_state, "")
}

pub fn fetch_msgs_batch_per_contact(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    last_msg_idx: u64,
    limit: Option<u32>,
    reverse: Option<bool>,
    contact: String,
) -> Result<RunReturn> {
    let rr: RunReturn = bindings::fetch_msgs_batch_per_contact(
        &seed,
        &unique_time,
        &full_state,
        last_msg_idx,
        limit,
        reverse,
        &contact,
    )
    .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
    .into();
    let rr = chunk::handle_chunks(rr, &full_state, &seed)?;
    // a batch has no alias for the ack
    tribe_moved::take_tribe_moves(rr, &seed, &unique_time, &full_state, "")
}

pub fn fetch_msgs_batch_okkey(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    last_msg_idx: u64,
    limit: Option<u32>,
    reverse: Option<bool>,
) -> Result<RunReturn> {
    let rr: RunReturn = bindings::fetch_msgs_batch_okkey(
        &seed,
        &unique_time,
        &full_state,
        last_msg_idx,
        limit,
        reverse,
    )
    .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
    .into();
    let rr = chunk::handle_chunks(rr, &full_state, &seed)?;
    // a batch has no alias for the ack
    tribe_moved::take_tribe_moves(rr, &seed, &unique_time, &full_state, "")
}

pub fn fetch_first_msgs_per_key(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    last_msg_idx: u64,
    limit: Option<u32>,
    reverse: Option<bool>,
) -> Result<RunReturn> {
    Ok(bindings::fetch_first_msgs_per_key(&seed, &unique_time, &full_state, last_msg_idx, limit, reverse)
        .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
        .into())
}

pub fn fetch_payments(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    since: Option<u64>,
    limit: Option<u32>,
    scid: Option<u64>,
    remote_only: Option<bool>,
    min_msat: Option<u64>,
    reverse: Option<bool>,
) -> Result<RunReturn> {
    Ok(bindings::fetch_payments(
        &seed,
        &unique_time,
        &full_state,
        since,
        limit,
        scid,
        remote_only,
        min_msat,
        reverse,
    )
    .map_err(|e| SphinxError::FetchMsgsFailed { r: e.to_string() })?
    .into())
}

pub fn get_tags(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    tags: Vec<String>,
    pubkey: Option<String>,
) -> Result<RunReturn> {
    Ok(
        bindings::get_tags(&seed, &unique_time, &full_state, tags, pubkey)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn delete_msgs(
    seed: String,
    unique_time: String,
    full_state: Vec<u8>,
    pubkey: Option<String>,
    msg_idxs: Option<Vec<u64>>,
) -> Result<RunReturn> {
    Ok(
        bindings::delete_msgs(&seed, &unique_time, &full_state, pubkey, msg_idxs)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn add_node(node: String) -> Result<RunReturn> {
    Ok(bindings::add_node(&node)
        .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
        .into())
}

pub fn concat_route(
    full_state: Vec<u8>,
    end_hops: String,
    router_pubkey: String,
    amt_msat: u64,
) -> Result<RunReturn> {
    Ok(
        bindings::concat_route(&full_state, &end_hops, &router_pubkey, amt_msat)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

pub fn signed_timestamp(seed: String, idx: u64, time: String, network: String) -> Result<String> {
    Ok(bindings::signed_timestamp(&seed, idx, &time, &network)
        .map_err(|e| SphinxError::BadCiper { r: e.to_string() })?
        .into())
}

pub fn find_route(
    full_state: Vec<u8>,
    to_pubkey: String,
    to_route_hint: Option<String>,
    amt_msat: u64,
) -> Result<String> {
    Ok(
        bindings::find_route(&full_state, &to_pubkey, to_route_hint, amt_msat)
            .map_err(|e| SphinxError::SendFailed { r: e.to_string() })?
            .into(),
    )
}

impl From<bindings::Msg> for Msg {
    fn from(rr: bindings::Msg) -> Self {
        Msg {
            r#type: rr.r#type,
            message: rr.message,
            sender: rr.sender,
            uuid: rr.uuid,
            tag: rr.tag,
            index: rr.index,
            msat: rr.msat,
            timestamp: rr.timestamp,
            sent_to: rr.sent_to,
            from_me: rr.from_me,
            payment_hash: rr.payment_hash,
            error: rr.error,
        }
    }
}

impl From<bindings::ParsedInvite> for ParsedInvite {
    fn from(rr: bindings::ParsedInvite) -> Self {
        ParsedInvite {
            code: rr.code,
            inviter_contact_info: rr.inviter_contact_info,
            inviter_alias: rr.inviter_alias,
            initial_tribe: rr.initial_tribe,
            lsp_host: rr.lsp_host,
        }
    }
}

impl From<bindings::RunReturn> for RunReturn {
    fn from(rr: bindings::RunReturn) -> Self {
        RunReturn {
            msgs: rr.msgs.into_iter().map(|m| m.into()).collect(),
            msgs_total: rr.msgs_total,
            msgs_counts: rr.msgs_counts,
            subscription_topics: rr.subscription_topics,
            settle_topic: rr.settle_topic,
            settle_payload: rr.settle_payload,
            asyncpay_topic: rr.asyncpay_topic,
            asyncpay_payload: rr.asyncpay_payload,
            register_topic: rr.register_topic,
            register_payload: rr.register_payload,
            topics: rr.topics,
            payloads: rr.payloads,
            state_mp: rr.state_mp,
            state_to_delete: rr.state_to_delete,
            new_balance: rr.new_balance,
            my_contact_info: rr.my_contact_info,
            sent_status: rr.sent_status,
            settled_status: rr.settled_status,
            asyncpay_tag: rr.asyncpay_tag,
            register_response: rr.register_response,
            error: rr.error,
            new_tribe: rr.new_tribe,
            tribe_members: rr.tribe_members,
            new_invite: rr.new_invite,
            inviter_contact_info: rr.inviter_contact_info,
            inviter_alias: rr.inviter_alias,
            initial_tribe: rr.initial_tribe,
            lsp_host: rr.lsp_host,
            invoice: rr.invoice,
            route: rr.route,
            node: rr.node,
            last_read: rr.last_read,
            mute_levels: rr.mute_levels,
            payments: rr.payments,
            payments_total: rr.payments_total,
            tags: rr.tags,
            deleted_msgs: rr.deleted_msgs,
            new_child_idx: rr.new_child_idx,
            ping: rr.ping,
            tribe_moved: tribe_moved::parse_tribe_moved(rr.tribe_moved),
        }
    }
}
