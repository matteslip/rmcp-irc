//! Owner-bound IRC authentication through a real MCP router and loopback IRC transcript.

use std::{sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

use crate::{
    agent::{actor::CompletionMode, state::ConnectionState},
    config::Config,
    error::GatewayError,
    gateway::{ConnectRequest, Gateway},
    irc::{
        registration::{NickConflictPolicy, Nickname},
        target::ChannelName,
        wire::OutboundMessage,
    },
    mcp::authorization::OwnerId,
    tests::streamable_http::{Envelope, authorized, router_for, send},
};

const PROFILES: &str = r#"
[[mcp.profiles]]
bearer_token = { env = "CARGO_PKG_VERSION" }
sasl = { username = "alice", password = { env = "CARGO_PKG_LICENSE" }, bootstrap = true }
[[mcp.profiles]]
bearer_token = { env = "CARGO_PKG_RUST_VERSION" }
sasl = { username = "bob", password = { env = "CARGO_PKG_HOMEPAGE" } }
"#;

async fn setup(source: &str) -> (TcpListener, Config) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mut config: Config = toml::from_str(source).expect("configuration");
    config.irc.host = "127.0.0.1".into();
    config.irc.port = listener.local_addr().expect("address").port();
    config.reconnect.initial_delay_ms = 10;
    config.validate().expect("valid configuration");
    (listener, config)
}

async fn line(peer: &mut BufReader<TcpStream>) -> String {
    let mut text = String::new();
    peer.read_line(&mut text).await.expect("read");
    assert!(text.ends_with("\r\n"));
    text.truncate(text.len() - 2);
    text
}

async fn reply(peer: &mut BufReader<TcpStream>, message: &str) {
    peer.write_all(format!("{message}\r\n").as_bytes())
        .await
        .expect("reply");
}

async fn negotiate(listener: &TcpListener, bootstrap: bool) -> BufReader<TcpStream> {
    let (stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("expected a connection")
        .expect("accept");
    let mut peer = BufReader::new(stream);
    assert_eq!(line(&mut peer).await, "CAP LS 302");
    assert!(line(&mut peer).await.starts_with("NICK "));
    assert!(line(&mut peer).await.starts_with("USER "));
    reply(&mut peer, ":s CAP * LS * :sasl=PLAIN,EXTERNAL").await;
    reply(
        &mut peer,
        ":s CAP * LS :draft/account-registration=before-connect,custom-account-name,max-password-length=256,min-password-length=8",
    )
    .await;
    let caps = if bootstrap {
        "draft/account-registration sasl"
    } else {
        "sasl"
    };
    assert_eq!(line(&mut peer).await, format!("CAP REQ :{caps}"));
    reply(&mut peer, &format!(":s CAP * ACK :{caps}")).await;
    peer
}

async fn sasl(peer: &mut BufReader<TcpStream>, account: &str, password: &str) {
    assert_eq!(line(peer).await, "AUTHENTICATE PLAIN");
    reply(peer, "AUTHENTICATE +").await;
    let payload = STANDARD.encode(format!("\0{account}\0{password}"));
    assert!(line(peer).await == format!("AUTHENTICATE {payload}"));
    reply(peer, &format!(":s 900 * n!u@h {account} :Logged in")).await;
    reply(peer, ":s 903 * :Authenticated").await;
}

async fn welcome(peer: &mut BufReader<TcpStream>, nick: &str) {
    assert_eq!(line(peer).await, "CAP END");
    reply(peer, &format!(":s 001 {nick} :Welcome")).await;
    reply(peer, &format!(":s 422 {nick} :No MOTD")).await;
    assert_eq!(line(peer).await, "HELP INDEX");
}

#[tokio::test]
async fn http_profiles_follow_the_bearer_not_user_or_nick_even_after_reconnect() {
    let (listener, config) = setup(PROFILES).await;
    let (gateway, callers) = Gateway::for_http(config, &[]).expect("profiles");
    let gateway = Arc::new(gateway);
    let router = router_for(gateway.clone(), callers);
    let alice = env!("CARGO_PKG_VERSION");
    let bob = env!("CARGO_PKG_RUST_VERSION");
    let password = env!("CARGO_PKG_LICENSE");
    let request = |token, nick| {
        authorized(
            Envelope::tool_call("irc.connect", json!({"nickname": nick, "username": nick})),
            Some(token),
        )
    };
    let ((_, result), first) = tokio::join!(send(&router, request(alice, "bob")), async {
        let mut peer = negotiate(&listener, true).await;
        assert!(line(&mut peer).await == format!("REGISTER alice * :{password}"));
        reply(&mut peer, ":s REGISTER SUCCESS alice :Logged in").await;
        welcome(&mut peer, "bob").await;
        peer
    });
    assert_eq!(
        result["result"]["structuredContent"]["ok"], true,
        "{result}"
    );
    let ((_, result), _second) = tokio::join!(send(&router, request(bob, "alice")), async {
        let mut peer = negotiate(&listener, false).await;
        sasl(&mut peer, "bob", env!("CARGO_PKG_HOMEPAGE")).await;
        welcome(&mut peer, "alice").await;
        peer
    });
    assert_eq!(
        result["result"]["structuredContent"]["ok"], true,
        "{result}"
    );
    let ids = gateway.agent_ids_for(&OwnerId::from_bearer(alice)).await;
    assert_eq!(ids.len(), 1);
    let id = &ids[0];
    assert!(
        gateway
            .authorize_agent(&OwnerId::from_bearer(bob), id)
            .await
            .is_err()
    );
    let (_, refused) = send(
        &router,
        authorized(
            Envelope::tool_call(
                "irc.execute",
                json!({
                    "agent_id": id,
                    "command": "rEgIsTeR",
                    "params": ["other", "*"],
                    "trailing": "client-supplied-password",
                    "response_mode": "fire_and_forget",
                }),
            ),
            Some(alice),
        ),
    )
    .await;
    assert_eq!(refused["result"]["isError"], true);
    assert!(!refused.to_string().contains("client-supplied-password"));
    let snapshot = gateway.snapshot(id).await.expect("snapshot");
    assert_eq!(snapshot.state.identity.account.as_deref(), Some("alice"));

    drop(first);
    let mut reconnected = negotiate(&listener, false).await;
    sasl(&mut reconnected, "alice", password).await;
    welcome(&mut reconnected, "bob").await;
    let page = gateway
        .read_events(id, None, 100, Duration::ZERO, Default::default())
        .await
        .expect("journal");
    let events = serde_json::to_string(&page).expect("events");
    assert!(!events.contains("REGISTER"));
    assert!(!events.contains(password));
    assert!(!events.contains("client-supplied-password"));
    assert!(!events.contains(&STANDARD.encode(format!("\0alice\0{password}"))));
    gateway.shutdown_all(None).await;
}

fn request() -> ConnectRequest {
    ConnectRequest {
        nickname: Nickname::new("guest").expect("nickname"),
        nickname_fallbacks: Vec::new(),
        nick_conflict_policy: NickConflictPolicy::Fail,
        username: None,
        real_name: None,
        channels: Default::default(),
        activity: Default::default(),
        client: None,
    }
}

#[tokio::test]
async fn incomplete_or_ambiguous_authorization_never_selects_an_account() {
    let (_listener, config) = setup(PROFILES).await;
    assert!(Gateway::for_http(config.clone(), &["legacy".into()]).is_err());
    let (gateway, _) = Gateway::for_http(config.clone(), &[]).expect("profiles");
    assert!(gateway.connect(request()).await.is_err());
    assert!(
        gateway
            .connect_as(OwnerId::from_bearer("unknown"), request(), None)
            .await
            .is_err()
    );
    for key in ["CARGO_PKG_VERSION", "RMCP_MISSING_PROFILE_TOKEN_FOR_TEST"] {
        let mut invalid = config.clone();
        invalid.mcp.profiles.as_mut().unwrap()[1].bearer_token.env = key.into();
        assert!(Gateway::for_http(invalid, &[]).is_err());
    }
}

#[tokio::test]
async fn stdio_bootstrap_authenticates_an_existing_name_but_never_accepts_another() {
    let (listener, config) = setup(
        r#"[irc.sasl]
username = "alice"
password = { env = "CARGO_PKG_LICENSE" }
bootstrap = true"#,
    )
    .await;
    assert!(Gateway::for_http(config.clone(), &[]).is_err());
    let gateway = Gateway::new(config);
    for response in [
        "REGISTER SUCCESS other",
        "REGISTER VERIFICATION_REQUIRED alice",
        "FAIL REGISTER ACCOUNT_EXISTS other",
        "FAIL REGISTER WEAK_PASSWORD alice",
    ] {
        let (result, ()) = tokio::join!(gateway.connect(request()), async {
            let mut peer = negotiate(&listener, true).await;
            assert!(line(&mut peer).await.starts_with("REGISTER alice * :"));
            reply(&mut peer, &format!(":s {response} :do-not-echo")).await;
            let mut data = String::new();
            assert_eq!(peer.read_line(&mut data).await.expect("closed"), 0);
        });
        let error = result.expect_err("must not register as a guest");
        assert!(!error.to_string().contains("do-not-echo"));
        assert_eq!(gateway.agent_count().await, 0);
    }
    for failure in [
        ":s 904 * :do-not-echo",
        ":s 900 * n!u@h other :Wrong account",
    ] {
        let (result, ()) = tokio::join!(gateway.connect(request()), async {
            let mut peer = negotiate(&listener, true).await;
            assert!(line(&mut peer).await.starts_with("REGISTER alice * :"));
            reply(&mut peer, ":s FAIL REGISTER ACCOUNT_EXISTS alice :Taken").await;
            assert_eq!(line(&mut peer).await, "AUTHENTICATE PLAIN");
            reply(&mut peer, "AUTHENTICATE +").await;
            assert!(line(&mut peer).await.starts_with("AUTHENTICATE "));
            reply(&mut peer, failure).await;
            let mut data = String::new();
            assert_eq!(peer.read_line(&mut data).await.expect("closed"), 0);
        });
        let error = result.expect_err("SASL must authenticate the configured account");
        assert!(!error.to_string().contains("do-not-echo"));
        assert_eq!(gateway.agent_count().await, 0);
    }
    let (result, _peer) = tokio::join!(gateway.connect(request()), async {
        let mut peer = negotiate(&listener, true).await;
        assert!(line(&mut peer).await.starts_with("REGISTER alice * :"));
        reply(&mut peer, ":s FAIL REGISTER ACCOUNT_EXISTS alice :Taken").await;
        sasl(&mut peer, "alice", env!("CARGO_PKG_LICENSE")).await;
        welcome(&mut peer, "guest").await;
        peer
    });
    result.expect("existing account logged in");
    gateway.shutdown_all(None).await;
}

#[tokio::test]
async fn bootstrap_keeps_processing_nick_collisions_until_the_account_reply() {
    let (listener, config) = setup(PROFILES).await;
    let (gateway, _) = Gateway::for_http(config, &[]).expect("profiles");
    let owner = OwnerId::from_bearer(env!("CARGO_PKG_VERSION"));
    let mut connect = request();
    connect.nick_conflict_policy = NickConflictPolicy::Suffix;
    let (result, _peer) = tokio::join!(gateway.connect_as(owner, connect, None), async {
        let mut peer = negotiate(&listener, true).await;
        assert!(line(&mut peer).await.starts_with("REGISTER alice * :"));
        for _ in 0..2 {
            reply(&mut peer, ":s 433 * guest :Name in use").await;
            assert!(line(&mut peer).await.starts_with("NICK "));
        }
        reply(&mut peer, ":s REGISTER SUCCESS alice :Logged in").await;
        welcome(&mut peer, "guest_3").await;
        peer
    });
    assert!(
        result
            .expect("registered under a fallback")
            .nickname_adjusted
    );
    gateway.shutdown_all(None).await;
}

#[tokio::test]
async fn account_loss_stops_writes_and_retry_but_preserves_status_and_disconnect() {
    for (reconnect, loss) in [
        (false, ":s 900 guest guest!u@h other :Changed account"),
        (false, ":s 901 guest guest!u@h :Logged out"),
        (false, ":Guest!u@h ACCOUNT *"),
        (false, ":guest!u@h ACCOUNT other"),
        (true, ":s 901 guest guest!u@h :Logged out"),
        (true, ":s 904 * :Credential refused"),
    ] {
        let (listener, config) = setup(PROFILES).await;
        let (gateway, _) = Gateway::for_http(config, &[]).expect("profiles");
        let owner = OwnerId::from_bearer(env!("CARGO_PKG_RUST_VERSION"));
        let mut connect = request();
        if reconnect {
            connect.channels.insert(ChannelName::new("#room").unwrap());
        }
        let (result, mut peer) = tokio::join!(gateway.connect_as(owner, connect, None), async {
            let mut peer = negotiate(&listener, false).await;
            sasl(&mut peer, "bob", env!("CARGO_PKG_HOMEPAGE")).await;
            welcome(&mut peer, "guest").await;
            if reconnect {
                assert_eq!(line(&mut peer).await, "JOIN #room");
                reply(&mut peer, ":guest!u@h JOIN #room").await;
                for command in ["NAMES", "TOPIC", "MODE"] {
                    assert_eq!(line(&mut peer).await, format!("{command} #room"));
                }
            }
            peer
        });
        let id = result.expect("connected").agent_id;
        if reconnect {
            drop(peer);
            peer = negotiate(&listener, false).await;
            if loss.contains(" 904 ") {
                assert_eq!(line(&mut peer).await, "AUTHENTICATE PLAIN");
                reply(&mut peer, "AUTHENTICATE +").await;
                assert!(line(&mut peer).await.starts_with("AUTHENTICATE "));
            } else {
                sasl(&mut peer, "bob", env!("CARGO_PKG_HOMEPAGE")).await;
                welcome(&mut peer, "guest").await;
                assert_eq!(line(&mut peer).await, "JOIN #room");
            }
        } else {
            reply(&mut peer, ":someone!u@h ACCOUNT *").await;
            reply(&mut peer, ":guest!u@h ACCOUNT BOB").await;
            reply(&mut peer, "PING :alive").await;
            assert_eq!(line(&mut peer).await, "PONG :alive");
        }
        reply(&mut peer, loss).await;
        let closed =
            tokio::time::timeout(Duration::from_secs(3), peer.read_line(&mut String::new()))
                .await
                .expect("must close the socket")
                .expect("read");
        assert_eq!(closed, 0, "{loss}");
        let state = gateway.snapshot(&id).await.expect("status").state;
        assert_eq!(
            state.connection_state,
            ConnectionState::TerminalError,
            "{loss}"
        );
        assert!(!state.registered);
        assert!(state.identity.account.is_none());
        assert!(state.reconnect.next_attempt_at.is_none());
        let result = gateway
            .execute(
                &id,
                OutboundMessage::new("PING", vec!["blocked".into()]),
                CompletionMode::FireAndForget,
                Duration::from_secs(1),
            )
            .await;
        assert!(matches!(result, Err(GatewayError::NotConnected(_))));
        let receipt = gateway.disconnect(&id, None).await.expect("disconnect");
        assert!(!receipt.quit_sent);
    }
}
