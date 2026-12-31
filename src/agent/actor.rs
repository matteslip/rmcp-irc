//! Supervised exclusive-writer boundary for one upstream IRC identity.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use rand::rng;
use schemars::JsonSchema;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, broadcast, mpsc, oneshot, watch},
    time::{Instant, MissedTickBehavior},
};
use tokio_util::{codec::Framed, sync::CancellationToken};

use crate::{
    config::{Config, IrcTransport},
    dcc::{
        chat::{DccChatEvent, DccChatHandle, spawn_chat},
        confine::{ReceiveChoice, ReceiveDestination},
        manager::DccManager,
        negotiation::{CtcpMessage, DccOffer, encode_address, parse_address, validate_filename},
        runtime::{accept_offer, bind_listener, connect as connect_direct, offer_accept_timeout},
        session::{DccDirection, DccKind, DccSession, DccSessionId, DccState},
        transfer::{
            DestinationConflict, ReceiveOptions, ReceivedFile, TransferOptions, TransferProgress,
            receive_file, send_file,
        },
    },
    error::{GatewayError, Result},
    irc::{
        capabilities::{
            CapabilityAction, CapabilityNegotiator, CompatibilityCatalog, HelpCollector,
            SaslMechanism, SaslPolicy,
        },
        codec::{CodecError, InboundFrame, IrcCodec, OutboundFrame},
        commands::{ResponseStrategy, strategy_for_message},
        correlation::{
            CommandId, CommandResult, Completion, Correlator, CorrelatorLimits, MessageAttribution,
            PendingCommand,
        },
        history::HistoryReference,
        isupport::IsupportRegistry,
        playback::{Frame, MultilineReader},
        registration::{NickConflictPolicy, Nickname, NicknamePlan, NicknameRejection},
        semantic::project,
        target::ChannelName,
        wire::{LineBudget, OutboundMessage, WireMessage},
    },
    mcp::{
        resources::ResourceUris,
        watch::{WatchFilter, WatchRegistry},
    },
    time::Timestamp,
};

use super::{
    AgentId,
    connection::{BoxedIrcStream, connect},
    journal::{
        ActivityQuery, ActivityTally, ConnectionEvent, CorrelationRole, CursorQuery,
        DccChatMessage, DccFailure, EventClass, EventCorrelation, EventCursor, EventDirection,
        EventOrigin, EventPage, EventPayload, EventVerbosity, IrcEvent, JournalStats,
        MalformedLine, NewEvent, RecentQuery, addresses_nickname,
    },
    reconnect::ReconnectBackoff,
    state::{
        AgentState, ChannelState, ConnectionState, MotdSource, MotdState, MotdStatus,
        ReconnectState,
    },
};

type IrcFramed = Framed<BoxedIrcStream, IrcCodec>;

/// Validated values required to register and restore one guest identity.
#[derive(Clone, Debug)]
pub struct RegistrationRequest {
    /// Server-selected SASL identity, reused across reconnects and independent of USER.
    pub sasl: Option<crate::config::SaslConfig>,
    /// Preferred nickname.
    pub nickname: Nickname,
    /// Ordered caller-supplied alternatives.
    pub nickname_fallbacks: Vec<Nickname>,
    /// Collision behavior after explicit candidates.
    pub nick_conflict_policy: NickConflictPolicy,
    /// USER username.
    pub username: String,
    /// USER real-name field.
    pub real_name: String,
    /// Initial and remembered channels.
    pub channels: BTreeSet<ChannelName>,
}

/// Successful registration details returned before the handle is published.
#[derive(Clone, Debug)]
pub struct RegistrationReceipt {
    /// Final accepted nickname.
    pub nickname: Nickname,
    /// Whether the preferred candidate changed.
    pub nickname_adjusted: bool,
    /// Complete initial MOTD state.
    pub motd: MotdState,
}

/// One observable stage of an initial connect.
///
/// Registering an IRC guest is a sequence of round trips — transport, capability
/// negotiation, authentication, welcome, MOTD, rejoins — that the caller
/// experiences as a single opaque wait of up to `onboarding.connect_timeout_ms`.
/// These are the points at which something verifiable has changed, published so
/// the tool handling the request can narrate them without knowing anything about
/// the IRC protocol.
///
/// Two properties are deliberate. The steps are *ordinals*, not a count of work
/// completed, because the sequence is increasing rather than contiguous: a guest
/// connection never authenticates, and a server may have no MOTD to send.
/// "Registered" and "autojoin synchronized" are also separate stages — the
/// server accepting a nickname and the guest being present in its channels are
/// different facts, and a caller that acts on the first as though it were the
/// second will address a channel it has not joined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectMilestone {
    /// Opening the transport to the configured server.
    Connecting,
    /// The transport is up, encrypted or not as configured.
    TransportReady {
        /// Whether the transport is TLS rather than plain TCP.
        encrypted: bool,
    },
    /// Capability negotiation settled; nothing further will be requested.
    CapabilitiesNegotiated,
    /// The server accepted the configured account credential.
    Authenticated,
    /// The server issued its welcome for an accepted nickname.
    Registered,
    /// The MOTD arrived in full, or the server reported having none.
    MotdComplete,
    /// Configured and remembered channels have been rejoined.
    AutojoinSynchronized,
}

impl ConnectMilestone {
    /// How many stages one connect can report.
    ///
    /// This is the `total` a progress notification carries, so it counts the
    /// stages that exist rather than the ones a particular connect reaches.
    pub const TOTAL: u32 = 7;

    /// Position of this stage in the sequence, counted from one.
    ///
    /// One-based so the first report is distinguishable from "nothing has
    /// happened yet", which zero would not be.
    pub const fn step(self) -> u32 {
        match self {
            Self::Connecting => 1,
            Self::TransportReady { .. } => 2,
            Self::CapabilitiesNegotiated => 3,
            Self::Authenticated => 4,
            Self::Registered => 5,
            Self::MotdComplete => 6,
            Self::AutojoinSynchronized => 7,
        }
    }

    /// What reaching this stage means, for a human reading progress.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Connecting => "Opening a connection to the IRC server.",
            Self::TransportReady { encrypted: true } => "TLS established.",
            Self::TransportReady { encrypted: false } => "Connected over plain TCP.",
            Self::CapabilitiesNegotiated => "Capability negotiation complete.",
            Self::Authenticated => "IRC account authentication accepted.",
            Self::Registered => "Registered with the server.",
            Self::MotdComplete => "Message of the day received.",
            Self::AutojoinSynchronized => "Autojoin channels synchronized.",
        }
    }
}

/// Completion strategy selected by the requesting tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletionMode {
    /// Use static and negotiated protocol knowledge.
    Auto,
    /// Require labeled collection for an otherwise unknown command.
    Collect,
    /// Complete immediately after a successful write.
    FireAndForget,
    /// A logical message submitted through `irc.send`.
    Send {
        /// Require a labeled self-echo carrying a server message ID.
        require_echo: bool,
        /// Optional physical lines for one client-initiated batch.
        multiline: Option<crate::irc::multiline::Batch>,
    },
}

/// One structured outbound actor operation.
#[derive(Clone, Debug)]
pub struct ExecuteRequest {
    /// Message without a raw CRLF-delimited line.
    pub message: OutboundMessage,
    /// Collector selection.
    pub completion_mode: CompletionMode,
    /// Caller-selected deadline, bounded by configuration.
    pub timeout: Duration,
}

/// Complete immutable actor view used by MCP resources and status.
#[derive(Clone, Debug, JsonSchema, Serialize)]
pub struct AgentSnapshot {
    /// Advisory reduced state.
    pub state: AgentState,
    /// Capability, ISUPPORT, command, CTCP, and DCC compatibility.
    pub protocol: CompatibilityCatalog,
    /// Active line budget after ISUPPORT and local ceilings.
    pub line_budget: ActiveLineBudget,
    /// Journal bounds.
    pub journal: JournalStats,
    /// Small recent event window.
    pub recent_events: Vec<IrcEvent>,
    /// Direct sessions retained by this actor.
    pub dcc_sessions: Vec<DccSession>,
}

/// JSON-friendly active IRC line limits.
#[derive(Clone, Copy, Debug, JsonSchema, Serialize)]
pub struct ActiveLineBudget {
    /// IRC message body including CRLF.
    pub max_body_bytes: usize,
    /// IRCv3 tag section including its separator.
    pub max_tag_bytes: usize,
}

impl From<LineBudget> for ActiveLineBudget {
    fn from(value: LineBudget) -> Self {
        Self {
            max_body_bytes: value.max_body_bytes,
            max_tag_bytes: value.max_tag_bytes,
        }
    }
}

/// Completed clean shutdown details.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct DisconnectReceipt {
    /// Whether QUIT reached the upstream writer.
    pub quit_sent: bool,
    /// Direct sessions closed while stopping.
    pub dcc_sessions_closed: usize,
}

/// Caller choices when accepting an incoming DCC offer.
#[derive(Clone, Debug)]
pub struct DccAcceptRequest {
    /// Offered session.
    pub session_id: DccSessionId,
    /// Required receive root and root-relative destination for incoming SEND;
    /// absent for CHAT, which writes nothing.
    pub destination: Option<ReceiveChoice>,
    /// Existing destination behavior.
    pub conflict: DestinationConflict,
}

/// Commands accepted by an agent actor over its bounded queue.
#[derive(Debug)]
enum AgentCommand {
    Execute {
        generation: u64,
        request: ExecuteRequest,
        completion: oneshot::Sender<Result<CommandResult>>,
    },
    ReadEvents {
        cursor: Option<EventCursor>,
        limit: usize,
        wait: Duration,
        query: CursorQuery,
        completion: oneshot::Sender<Result<EventPage>>,
    },
    ReadRecent {
        limit: usize,
        query: RecentQuery,
        completion: oneshot::Sender<Vec<IrcEvent>>,
    },
    TallyActivity {
        cursor: Option<EventCursor>,
        filters: Vec<WatchFilter>,
        inline_mentions: usize,
        completion: oneshot::Sender<ActivityTally>,
    },
    Snapshot {
        completion: oneshot::Sender<AgentSnapshot>,
    },
    DccChatOpen {
        peer: String,
        reverse: bool,
        completion: oneshot::Sender<Result<DccSession>>,
    },
    DccChatSend {
        session_id: DccSessionId,
        text: String,
        completion: oneshot::Sender<Result<()>>,
    },
    DccSend {
        peer: String,
        source_path: PathBuf,
        filename: Option<String>,
        reverse: bool,
        completion: oneshot::Sender<Result<DccSession>>,
    },
    DccAccept {
        request: DccAcceptRequest,
        completion: oneshot::Sender<Result<DccSession>>,
    },
    DccReject {
        session_id: DccSessionId,
        completion: oneshot::Sender<Result<DccSession>>,
    },
    DccCancel {
        session_id: DccSessionId,
        completion: oneshot::Sender<Result<DccSession>>,
    },
    Disconnect {
        reason: Option<String>,
        completion: oneshot::Sender<Result<DisconnectReceipt>>,
    },
}

/// Cloneable routing handle held by the gateway.
#[derive(Clone, Debug)]
pub struct AgentHandle {
    id: AgentId,
    commands: mpsc::Sender<AgentCommand>,
    generation: watch::Receiver<u64>,
}

impl AgentHandle {
    /// Create the actor and its provisional registration result channel.
    pub fn spawn(
        id: AgentId,
        config: Arc<Config>,
        registration: RegistrationRequest,
        resource_updates: broadcast::Sender<String>,
        watches: Arc<WatchRegistry>,
        capacity_permit: OwnedSemaphorePermit,
        milestones: Option<mpsc::Sender<ConnectMilestone>>,
    ) -> (
        Self,
        AgentActor,
        oneshot::Receiver<Result<RegistrationReceipt>>,
    ) {
        let (commands, command_rx) = mpsc::channel(config.limits.command_queue);
        let (generation_tx, generation) = watch::channel(0);
        let initial_state = AgentState::new(id.clone(), Timestamp::now());
        let (state_tx, _) = watch::channel(initial_state);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (dcc_events, dcc_event_rx) = mpsc::channel(config.limits.command_queue);
        let (dcc_chat_events, dcc_chat_event_rx) = mpsc::channel(config.limits.command_queue);
        let actor = AgentActor {
            id: id.clone(),
            config: config.clone(),
            registration,
            commands: command_rx,
            generation: generation_tx,
            state: state_tx,
            ready: Some(ready_tx),
            milestones,
            reached_milestones: 0,
            journal: super::journal::EventJournal::new(
                config.limits.event_count,
                config.limits.event_bytes,
            ),
            isupport: IsupportRegistry::new(),
            multiline: MultilineReader::default(),
            capabilities: CapabilityNegotiator::new(),
            protocol: protocol_catalog(),
            help_collector: HelpCollector::new(),
            correlator: Correlator::new(CorrelatorLimits {
                max_pending: config.limits.pending_commands,
                max_active_batches: config.limits.active_batches,
                max_replies_per_command: config.limits.replies_per_command,
            }),
            pending_commands: HashMap::new(),
            deferred_commands: VecDeque::new(),
            command_labels: HashMap::new(),
            command_first_events: HashMap::new(),
            pending_event_reads: Vec::new(),
            dcc: DccManager::new(config.dcc.max_sessions),
            dcc_events,
            dcc_event_rx,
            dcc_chat_events,
            dcc_chat_event_rx,
            dcc_chat_handles: HashMap::new(),
            dcc_tasks: HashMap::new(),
            dcc_cancellations: HashMap::new(),
            dcc_resume_offsets: HashMap::new(),
            recovery: VecDeque::new(),
            history_markers: BTreeMap::new(),
            seen_message_ids: HashSet::new(),
            seen_message_order: VecDeque::new(),
            motd_query: None,
            resource_updates,
            watches,
            started_at: Instant::now(),
            active_budget: LineBudget::TRADITIONAL,
            _capacity_permit: capacity_permit,
        };
        let handle = Self {
            id,
            commands,
            generation,
        };
        (handle, actor, ready_rx)
    }

    /// Execute and correlate one structured IRC command.
    pub async fn execute(&self, request: ExecuteRequest) -> Result<CommandResult> {
        let (completion, result) = oneshot::channel();
        let generation = *self.generation.borrow();
        self.send(AgentCommand::Execute {
            generation,
            request,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    /// Read the actor journal, optionally waiting for a change.
    pub async fn read_events(
        &self,
        cursor: Option<EventCursor>,
        limit: usize,
        wait: Duration,
        query: CursorQuery,
    ) -> Result<EventPage> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::ReadEvents {
            cursor,
            limit,
            wait,
            query,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    /// Read the newest matching retained events, oldest-first.
    ///
    /// Distinct from [`Self::read_events`], which answers "what is after this
    /// cursor". A conversational resource has no caller cursor and wants the
    /// end of the stream, so scanning from the newest record is what keeps a
    /// rare class such as a mention visible in a busy journal.
    pub async fn read_recent(&self, limit: usize, query: RecentQuery) -> Result<Vec<IrcEvent>> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::ReadRecent {
            limit,
            query,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))
    }

    /// Count what a set of watch selections retained after a cursor.
    ///
    /// Answered by the actor rather than assembled from a snapshot plus a read,
    /// because the selections have to be folded with the server's advertised
    /// `CASEMAPPING` and the actor is where that lives — and because a hint
    /// attached to every tool result must cost one round trip, not two.
    pub async fn tally_activity(
        &self,
        cursor: Option<EventCursor>,
        filters: Vec<WatchFilter>,
        inline_mentions: usize,
    ) -> Result<ActivityTally> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::TallyActivity {
            cursor,
            filters,
            inline_mentions,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))
    }

    /// Read a consistent actor-owned resource snapshot.
    pub async fn snapshot(&self) -> Result<AgentSnapshot> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::Snapshot { completion }).await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))
    }

    /// Open an outbound DCC CHAT offer.
    pub async fn dcc_chat_open(&self, peer: String, reverse: bool) -> Result<DccSession> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::DccChatOpen {
            peer,
            reverse,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    /// Queue one line to an active DCC CHAT socket.
    pub async fn dcc_chat_send(&self, session_id: DccSessionId, text: String) -> Result<()> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::DccChatSend {
            session_id,
            text,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    /// Offer one local file through DCC SEND.
    pub async fn dcc_send(
        &self,
        peer: String,
        source_path: PathBuf,
        filename: Option<String>,
        reverse: bool,
    ) -> Result<DccSession> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::DccSend {
            peer,
            source_path,
            filename,
            reverse,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    /// Accept an incoming DCC offer.
    pub async fn dcc_accept(&self, request: DccAcceptRequest) -> Result<DccSession> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::DccAccept {
            request,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    /// Reject an offered DCC session.
    pub async fn dcc_reject(&self, session_id: DccSessionId) -> Result<DccSession> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::DccReject {
            session_id,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    /// Cancel one active or offered DCC session.
    pub async fn dcc_cancel(&self, session_id: DccSessionId) -> Result<DccSession> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::DccCancel {
            session_id,
            completion,
        })
        .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    /// Request clean actor shutdown.
    pub async fn disconnect(&self, reason: Option<String>) -> Result<DisconnectReceipt> {
        let (completion, result) = oneshot::channel();
        self.send(AgentCommand::Disconnect { reason, completion })
            .await?;
        result
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))?
    }

    async fn send(&self, command: AgentCommand) -> Result<()> {
        self.commands
            .send(command)
            .await
            .map_err(|_| GatewayError::ActorStopped(self.id.clone()))
    }
}

struct PendingEventRead {
    cursor: Option<EventCursor>,
    limit: usize,
    query: CursorQuery,
    deadline: Instant,
    completion: oneshot::Sender<Result<EventPage>>,
}

#[derive(Clone, Debug)]
struct HistoryMarker {
    reference: HistoryReference,
    server_time: Option<Timestamp>,
}

impl HistoryMarker {
    fn advances(&self, before: &Self) -> bool {
        self.reference != before.reference
            && !matches!((self.server_time, before.server_time), (Some(a), Some(b)) if a < b)
    }
}

struct HistoryRecovery {
    channel: String,
    implicit_snapshot: bool,
    after: Option<HistoryMarker>,
    live: Option<HistoryMarker>,
    pages: usize,
    page: Option<HistoryPage>,
}

struct HistoryPage {
    sent: Instant,
    label: Option<String>,
    wrapper: Option<String>,
    batch: Option<String>,
    limit: usize,
    end: bool,
    count: usize,
    last: Option<HistoryMarker>,
    contains_anchor: bool,
}

fn is_history_batch_kind(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("chathistory")
        || kind.eq_ignore_ascii_case("draft/chathistory")
        || kind.eq_ignore_ascii_case("history")
}

/// Render a connection failure for `AgentState.last_error`.
///
/// A failure during reconnect never returns to a request, so this string and
/// the `connection.lifecycle` record carrying it are the only places a caller
/// can see why the relay is degraded. The `Display` form of a registration
/// failure drops the nicknames it tried, which is exactly the detail needed to
/// tell "the server refused our credentials" apart from "every candidate
/// nickname was taken", so spell them out here.
fn connection_failure_detail(error: &GatewayError) -> String {
    match error {
        GatewayError::Registration {
            attempted_nicknames,
            ..
        }
        | GatewayError::NicknameUnavailable {
            attempted_nicknames,
            ..
        } if !attempted_nicknames.is_empty() => format!(
            "{error} (attempted nicknames: {})",
            attempted_nicknames.join(", ")
        ),
        other => other.to_string(),
    }
}

/// When the next reconnect attempt is due, if one is scheduled at all.
///
/// A zero delay means the backoff sequence was reset and nothing is pending.
/// Anything else is `now` plus the delay — computed without overflowing, because
/// `reconnect.max_delay_ms` is operator-supplied and a delay large enough to run
/// off the end of the calendar would otherwise panic the actor rather than
/// merely schedule an attempt nobody lives to see. Such a delay clamps to
/// [`Timestamp::MAX`], which reports the truth: the relay is waiting, and not
/// until any date this configuration will reach.
fn scheduled_attempt_at(now: Timestamp, delay: Duration) -> Option<Timestamp> {
    if delay.is_zero() {
        return None;
    }
    Some(now.saturating_add(delay))
}

#[derive(Debug)]
enum DccRuntimeEvent {
    ChatConnected {
        session_id: DccSessionId,
        stream: TcpStream,
    },
    TransferProgress(TransferProgress),
    TransferConnected {
        session_id: DccSessionId,
    },
    TransferCompleted {
        session_id: DccSessionId,
        received: Option<ReceivedFile>,
        transferred_bytes: u64,
    },
    Failed {
        session_id: DccSessionId,
        error: String,
    },
}

/// Runtime task that owns one socket, reducer, journal, correlator, and DCC manager.
pub struct AgentActor {
    id: AgentId,
    config: Arc<Config>,
    registration: RegistrationRequest,
    commands: mpsc::Receiver<AgentCommand>,
    generation: watch::Sender<u64>,
    state: watch::Sender<AgentState>,
    ready: Option<oneshot::Sender<Result<RegistrationReceipt>>>,
    /// Where to publish initial-connect stages, when the caller asked to see
    /// them. Dropped once the initial connect settles: a later reconnect has no
    /// request waiting on it, so it has nobody to narrate to.
    milestones: Option<mpsc::Sender<ConnectMilestone>>,
    /// Stages already published for the connect attempt in progress, one bit
    /// per [`ConnectMilestone::step`].
    ///
    /// A milestone can be *reached* by more than one observation — capability
    /// negotiation settles on either an authentication or an end — and each
    /// stage is one report, so the emitting sites are deduplicated here rather
    /// than each having to know what the others saw.
    reached_milestones: u32,
    journal: super::journal::EventJournal,
    isupport: IsupportRegistry,
    multiline: MultilineReader,
    capabilities: CapabilityNegotiator,
    protocol: CompatibilityCatalog,
    help_collector: HelpCollector,
    correlator: Correlator,
    pending_commands: HashMap<CommandId, oneshot::Sender<Result<CommandResult>>>,
    deferred_commands: VecDeque<(ExecuteRequest, oneshot::Sender<Result<CommandResult>>)>,
    command_labels: HashMap<String, CommandId>,
    command_first_events: HashMap<CommandId, EventCursor>,
    pending_event_reads: Vec<PendingEventRead>,
    dcc: DccManager,
    dcc_events: mpsc::Sender<DccRuntimeEvent>,
    dcc_event_rx: mpsc::Receiver<DccRuntimeEvent>,
    dcc_chat_events: mpsc::Sender<DccChatEvent>,
    dcc_chat_event_rx: mpsc::Receiver<DccChatEvent>,
    dcc_chat_handles: HashMap<DccSessionId, DccChatHandle>,
    dcc_tasks: HashMap<DccSessionId, tokio::task::JoinHandle<()>>,
    dcc_cancellations: HashMap<DccSessionId, CancellationToken>,
    dcc_resume_offsets: HashMap<DccSessionId, watch::Sender<u64>>,
    recovery: VecDeque<HistoryRecovery>,
    history_markers: BTreeMap<String, HistoryMarker>,
    seen_message_ids: HashSet<String>,
    seen_message_order: VecDeque<String>,
    motd_query: Option<MotdState>,
    resource_updates: broadcast::Sender<String>,
    watches: Arc<WatchRegistry>,
    started_at: Instant,
    active_budget: LineBudget,
    _capacity_permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for AgentActor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentActor")
            .field("id", &self.id)
            .field("connection_state", &self.state.borrow().connection_state)
            .field("pending_commands", &self.pending_commands.len())
            .field("pending_event_reads", &self.pending_event_reads.len())
            .finish_non_exhaustive()
    }
}

impl AgentActor {
    /// Connect, supervise network failures, and stop when the command channel closes.
    pub async fn run(mut self) {
        let initial = tokio::time::timeout(
            Duration::from_millis(self.config.onboarding.connect_timeout_ms),
            self.establish(MotdSource::Initial),
        )
        .await;
        let (mut connection, receipt) = match initial {
            Ok(Ok(registered)) => registered,
            Ok(Err(error)) => {
                self.fail_initial(error);
                return;
            }
            Err(_) => {
                self.fail_initial(GatewayError::TimedOut(
                    "initial IRC registration and MOTD".into(),
                ));
                return;
            }
        };
        self.registration.nickname = receipt.nickname.clone();
        self.milestones = None;
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Ok(receipt));
        }

        let mut reconnect = ReconnectBackoff::new(self.config.reconnect.clone());
        'online: while let ConnectionExit::Lost(error) =
            self.serve_connection(&mut connection).await
        {
            drop(connection);
            self.fail_pending_commands(error.to_string());
            let mut failure = error;
            loop {
                let reason = connection_failure_detail(&failure);
                if matches!(failure, GatewayError::Authentication(_)) {
                    self.set_connection_state(ConnectionState::TerminalError, Some(reason));
                    self.close_dcc_sessions();
                    self.wait_reconnect(None).await;
                    break 'online;
                }
                self.set_connection_state(ConnectionState::Reconnecting, Some(reason));
                let delay = reconnect.next_delay(&mut rng());
                self.update_reconnect_state(reconnect.attempt(), delay);
                if self.wait_reconnect(Some(delay)).await == ReconnectDecision::Shutdown {
                    break 'online;
                }
                let timeout_ms = self.config.onboarding.connect_timeout_ms;
                failure = match tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    self.establish(MotdSource::Reconnect),
                )
                .await
                {
                    Ok(Ok((new_connection, receipt))) => {
                        connection = new_connection;
                        self.registration.nickname = receipt.nickname;
                        reconnect.reset();
                        self.update_reconnect_state(0, Duration::ZERO);
                        break;
                    }
                    Ok(Err(error)) => error,
                    Err(_) => GatewayError::TimedOut(format!(
                        "reconnect registration timed out after {timeout_ms}ms"
                    )),
                };
            }
        }
        self.finish_shutdown();
        tracing::debug!(agent_id = %self.id, "agent actor stopped");
    }

    fn fail_initial(&mut self, error: GatewayError) {
        self.set_connection_state(
            ConnectionState::TerminalError,
            Some(connection_failure_detail(&error)),
        );
        self.milestones = None;
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Err(error));
        }
        self.finish_shutdown();
    }

    /// Publish one connect stage, once, to whoever is awaiting this
    /// registration.
    ///
    /// Repeats are dropped here so the sequence a caller sees is the sequence
    /// of stages: several observations can mean "capability negotiation has
    /// settled", and reporting each of them would emit more stages than exist,
    /// overrun a channel sized for the whole sequence, and lose the *last*
    /// stage — the one saying the guest is finally present in its channels.
    ///
    /// What remains is best effort by construction. The channel holds every
    /// stage, so nothing is dropped even if nobody reads until the end, but
    /// progress is advisory: a caller that stopped reading must lose
    /// notifications rather than slow the connection down or fail it.
    fn reach(&mut self, milestone: ConnectMilestone) {
        let already_reported = 1_u32 << milestone.step();
        if self.reached_milestones & already_reported != 0 {
            return;
        }
        self.reached_milestones |= already_reported;
        if let Some(milestones) = &self.milestones {
            let _ = milestones.try_send(milestone);
        }
    }

    async fn establish(&mut self, source: MotdSource) -> Result<(IrcFramed, RegistrationReceipt)> {
        // One attempt, one sequence: a reconnect narrates itself from the start
        // rather than inheriting what the previous attempt already reported.
        self.reached_milestones = 0;
        self.set_connection_state(ConnectionState::Connecting, None);
        self.reach(ConnectMilestone::Connecting);
        let stream = connect(&self.config.irc).await?;
        self.reach(ConnectMilestone::TransportReady {
            encrypted: matches!(self.config.irc.transport, IrcTransport::Tls),
        });
        self.reset_connection_protocol();
        let mut framed = Framed::new(
            stream,
            IrcCodec::new(LineBudget::TRADITIONAL, self.config.limits.max_line_bytes),
        );
        self.set_connection_state(ConnectionState::Registering, None);
        let sasl = self.registration.sasl.as_ref();
        let credentials = self.config.resolve_credentials(sasl)?;
        let enroll = sasl.is_some_and(|identity| identity.bootstrap);
        let bound_account = enroll || self.config.mcp.profiles.is_some();
        let mut bootstrap = credentials
            .sasl
            .as_ref()
            .filter(|_| enroll && source == MotdSource::Initial);
        let sasl_policy = if credentials.sasl.is_some() {
            SaslPolicy::Authenticate(SaslMechanism::Plain)
        } else {
            SaslPolicy::Guest
        };
        self.capabilities =
            CapabilityNegotiator::with_sasl(sasl_policy).with_bootstrap(bootstrap.is_some());

        if let Some(password) = credentials.server_password.as_ref() {
            self.write_uncorrelated(
                &mut framed,
                OutboundMessage::new("PASS", Vec::new()).with_trailing(password.expose_secret()),
                false,
            )
            .await?;
        }
        self.write_uncorrelated(
            &mut framed,
            OutboundMessage::new("CAP", vec!["LS".into(), "302".into()]),
            true,
        )
        .await?;

        let mut nickname_plan = NicknamePlan::new(
            &self.registration.nickname,
            &self.registration.nickname_fallbacks,
            self.registration.nick_conflict_policy,
            self.isupport.advertised_nick_len(),
            self.config.onboarding.nickname_attempts,
        );
        let first =
            nickname_plan
                .next_candidate()
                .cloned()
                .ok_or_else(|| GatewayError::Registration {
                    message: "no valid nickname candidates remain".into(),
                    attempted_nicknames: Vec::new(),
                })?;
        let mut attempted = vec![first.to_string()];
        self.write_uncorrelated(
            &mut framed,
            OutboundMessage::new("NICK", vec![first.to_string()]),
            true,
        )
        .await?;
        self.write_uncorrelated(
            &mut framed,
            OutboundMessage::new(
                "USER",
                vec![self.registration.username.clone(), "0".into(), "*".into()],
            )
            .with_trailing(self.registration.real_name.clone()),
            true,
        )
        .await?;

        let mut registered_nickname = None;
        let mut motd = MotdState {
            source: Some(source),
            ..MotdState::default()
        };
        let mut authenticated = false;
        let mut account = None;
        let mut registering: Option<&str> = None;
        while let Some(frame) = framed.next().await {
            let frame =
                frame.map_err(|source| GatewayError::io("read IRC registration", source))?;
            let InboundFrame::Message(message) = frame else {
                if registering.is_some() {
                    return Err(GatewayError::Registration {
                        message: "malformed account registration reply".into(),
                        attempted_nicknames: attempted,
                    });
                }
                self.record_malformed(frame);
                continue;
            };
            let message = *message;
            if message.command.eq_ignore_ascii_case("PING") {
                self.send_pong(&mut framed, &message).await?;
            }

            let mut action = self.capabilities.apply(&message);
            self.observe_protocol(&message, &mut framed);
            if message.command.eq_ignore_ascii_case("REGISTER")
                || (message.command.eq_ignore_ascii_case("FAIL")
                    && message
                        .params
                        .first()
                        .is_some_and(|cmd| cmd.eq_ignore_ascii_case("REGISTER")))
            {
                // Replies can echo credentials. Only consume them for an outstanding REGISTER.
                let expected = registering.take();
                action = expected
                    .and_then(|name| Self::bootstrap_reply(&message, name))
                    .ok_or_else(|| GatewayError::Registration {
                        message: "account registration was not confirmed".into(),
                        attempted_nicknames: attempted.clone(),
                    })?;
                if action == CapabilityAction::EndNegotiation {
                    self.capabilities.account_registered();
                    account = expected.map(str::to_owned);
                    authenticated = true;
                }
            } else if !matches!(action, CapabilityAction::AuthenticationFailed { .. }) {
                let attribution = self.correlator.attribute(&message);
                let (origin, deduplicate) = self.history_origin(&message, &attribution);
                if authenticated {
                    self.check_account(&message, origin)?;
                }
                self.record_inbound(&message, &attribution, origin, deduplicate);
            }
            // Both actions mean the capability round has settled: the server has
            // answered every request, so the only steps left are authenticating
            // or ending. Reading it here rather than from `is_complete()` keeps
            // the stage ahead of authentication, which the negotiator folds into
            // the same completion flag.
            if matches!(
                action,
                CapabilityAction::Authenticate(_) | CapabilityAction::EndNegotiation
            ) {
                self.reach(ConnectMilestone::CapabilitiesNegotiated);
            }
            if !authenticated
                && let Some(sasl) = &credentials.sasl
                && matches!(message.numeric(), Some(900 | 901))
            {
                account = message.params.get(2).cloned();
                if message.numeric() == Some(901)
                    || (bound_account
                        && account.as_deref().is_none_or(|name| {
                            !self.isupport.case_mapping().same(name, &sasl.username)
                        }))
                {
                    return Err(GatewayError::Authentication(
                        "server did not retain the configured IRC identity".into(),
                    ));
                }
            }
            if matches!(action, CapabilityAction::Authenticate(_))
                && let Some(sasl) = bootstrap.take()
            {
                if !self.capabilities.can_register_account() {
                    return Err(GatewayError::Registration {
                        message: "pre-connect account registration is unavailable".into(),
                        attempted_nicknames: attempted,
                    });
                }
                self.write_uncorrelated(
                    &mut framed,
                    OutboundMessage::new("REGISTER", vec![sasl.username.clone(), "*".into()])
                        .with_trailing(sasl.password.expose_secret()),
                    false,
                )
                .await?;
                registering = Some(&sasl.username);
                continue;
            }
            match action {
                CapabilityAction::None => {}
                CapabilityAction::Request(capabilities) => {
                    self.write_uncorrelated(
                        &mut framed,
                        OutboundMessage::new("CAP", vec!["REQ".into()])
                            .with_trailing(capabilities.join(" ")),
                        true,
                    )
                    .await?;
                }
                CapabilityAction::Authenticate(mechanism) => {
                    self.write_uncorrelated(
                        &mut framed,
                        OutboundMessage::new("AUTHENTICATE", vec![mechanism.as_str().into()]),
                        true,
                    )
                    .await?;
                }
                CapabilityAction::SendAuthenticationPayload => {
                    if registering.is_some() {
                        return Err(GatewayError::Registration {
                            message: "unexpected authentication challenge during registration"
                                .into(),
                            attempted_nicknames: attempted,
                        });
                    }
                    self.send_sasl_payload(&mut framed, credentials.sasl.as_ref())
                        .await?;
                }
                CapabilityAction::AuthenticationFailed { numeric } => {
                    let message = format!("configured SASL authentication failed with {numeric}");
                    if numeric == 904 {
                        return Err(GatewayError::Authentication(message));
                    }
                    return Err(GatewayError::Registration {
                        message,
                        attempted_nicknames: attempted,
                    });
                }
                CapabilityAction::EndNegotiation => {
                    if credentials.sasl.is_some() {
                        authenticated |= message.numeric() == Some(903);
                        if !authenticated || !self.capabilities.is_active("sasl") {
                            return Err(GatewayError::Registration {
                                message: "configured SASL PLAIN is unavailable on the server"
                                    .into(),
                                attempted_nicknames: attempted,
                            });
                        }
                        self.state
                            .send_modify(|state| state.identity.account = account.take());
                        self.reach(ConnectMilestone::Authenticated);
                    }
                    self.write_uncorrelated(
                        &mut framed,
                        OutboundMessage::new("CAP", vec!["END".into()]),
                        true,
                    )
                    .await?;
                }
            }

            if let Some(rejection) = message.numeric().and_then(NicknameRejection::from_numeric) {
                if rejection.is_retriable()
                    && let Some(candidate) = nickname_plan.next_candidate().cloned()
                {
                    attempted.push(candidate.to_string());
                    self.write_uncorrelated(
                        &mut framed,
                        OutboundMessage::new("NICK", vec![candidate.to_string()]),
                        true,
                    )
                    .await?;
                    continue;
                }
                let detail = message
                    .trailing
                    .clone()
                    .unwrap_or_else(|| format!("nickname rejected with {rejection:?}"));
                // A name the server says is taken is answerable, and one policy
                // exists to answer it. Reporting that case distinctly is what
                // lets `irc.connect` ask for another name instead of guessing
                // one; every other registration failure stays terminal, because
                // no nickname would fix it.
                if rejection.is_retriable()
                    && self.registration.nick_conflict_policy == NickConflictPolicy::Elicit
                {
                    return Err(GatewayError::NicknameUnavailable {
                        message: detail,
                        attempted_nicknames: attempted,
                    });
                }
                return Err(GatewayError::Registration {
                    message: detail,
                    attempted_nicknames: attempted,
                });
            }

            match message.numeric() {
                Some(1) => {
                    if credentials.sasl.is_some() && !authenticated {
                        return Err(GatewayError::Registration {
                            message: "server welcomed the connection before authentication".into(),
                            attempted_nicknames: attempted,
                        });
                    }
                    let accepted = message
                        .params
                        .first()
                        .cloned()
                        .unwrap_or_else(|| attempted.last().cloned().unwrap_or_default());
                    let nickname =
                        Nickname::new(accepted).map_err(|error| GatewayError::Registration {
                            message: format!("server accepted an invalid nickname: {error}"),
                            attempted_nicknames: attempted.clone(),
                        })?;
                    self.state.send_modify(|state| {
                        state.identity.nickname = Some(nickname.to_string());
                        state.identity.username = Some(self.registration.username.clone());
                    });
                    registered_nickname = Some(nickname);
                    self.reach(ConnectMilestone::Registered);
                }
                Some(375 | 372 | 376 | 422) => {
                    if message.numeric() == Some(372) {
                        motd.lines
                            .push(message.trailing.clone().unwrap_or_default());
                    }
                    motd.wire_replies.push(message.clone());
                    if message.numeric() == Some(376) {
                        motd.status = MotdStatus::Received;
                        motd.text = motd.lines.join("\n");
                        motd.received_at = Some(Timestamp::now());
                        self.reach(ConnectMilestone::MotdComplete);
                    } else if message.numeric() == Some(422) {
                        motd.status = MotdStatus::NotAvailable;
                        motd.text = message.trailing.clone().unwrap_or_default();
                        motd.received_at = Some(Timestamp::now());
                        self.reach(ConnectMilestone::MotdComplete);
                    }
                }
                Some(numeric @ 400..=599)
                    if !matches!(numeric, 422 | 431 | 432 | 433 | 436 | 437) =>
                {
                    return Err(GatewayError::Registration {
                        message: message
                            .trailing
                            .clone()
                            .unwrap_or_else(|| format!("server returned numeric {numeric}")),
                        attempted_nicknames: attempted,
                    });
                }
                _ => {}
            }

            let motd_complete = motd.status != MotdStatus::NotReceived;
            if let Some(nickname) = registered_nickname.clone()
                && motd_complete
                && self.capabilities.is_complete()
            {
                self.finish_registration(&nickname, &motd);
                self.write_uncorrelated(
                    &mut framed,
                    OutboundMessage::new("HELP", vec!["INDEX".into()]),
                    true,
                )
                .await?;
                self.restore_channels(&mut framed, source).await?;
                self.state.send_modify(|state| {
                    let now = Timestamp::now();
                    state.set_connection_state(ConnectionState::Ready, now);
                    state.connected_since = Some(now);
                    state.reconnect = ReconnectState::default();
                });
                self.generation
                    .send_modify(|value| *value = value.wrapping_add(1));
                self.notify_resources(&["status", "state"]);
                self.reach(ConnectMilestone::AutojoinSynchronized);
                return Ok((
                    framed,
                    RegistrationReceipt {
                        nickname,
                        nickname_adjusted: nickname_plan.adjusted(),
                        motd,
                    },
                ));
            }
        }
        Err(GatewayError::Registration {
            message: "server closed the connection during registration".into(),
            attempted_nicknames: attempted,
        })
    }

    async fn serve_connection(&mut self, framed: &mut IrcFramed) -> ConnectionExit {
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            if !self.recovery.is_empty()
                && let Err(error) = self.recover_history(framed).await
            {
                return ConnectionExit::Lost(error);
            }
            tokio::select! {
                frame = framed.next() => match frame {
                    Some(Ok(InboundFrame::Message(message))) => {
                        if let Err(error) = self.handle_inbound(framed, *message).await {
                            return ConnectionExit::Lost(error);
                        }
                    }
                    Some(Ok(malformed)) => self.record_malformed(malformed),
                    Some(Err(source)) => {
                        return ConnectionExit::Lost(GatewayError::io("read IRC connection", source));
                    }
                    None => {
                        return ConnectionExit::Lost(GatewayError::NotConnected(self.id.clone()));
                    }
                },
                command = self.commands.recv() => {
                    let Some(command) = command else { return ConnectionExit::Shutdown };
                    match self.handle_online_command(command, framed).await {
                        Ok(true) => return ConnectionExit::Shutdown,
                        Ok(false) => {}
                        Err(error) => return ConnectionExit::Lost(error),
                    }
                }
                Some(event) = self.dcc_event_rx.recv() => self.handle_dcc_runtime_event(event),
                Some(event) = self.dcc_chat_event_rx.recv() => self.handle_dcc_chat_event(event),
                _ = tick.tick() => {
                    self.tick();
                    if let Err(error) = self.drain_deferred(framed).await {
                        return ConnectionExit::Lost(error);
                    }
                },
                else => return ConnectionExit::Shutdown,
            }
        }
    }

    async fn handle_inbound(&mut self, framed: &mut IrcFramed, message: WireMessage) -> Result<()> {
        if message.command.eq_ignore_ascii_case("PING") {
            self.send_pong(framed, &message).await?;
        }
        let action = self.capabilities.apply(&message);
        match action {
            CapabilityAction::Request(capabilities) => {
                self.write_uncorrelated(
                    framed,
                    OutboundMessage::new("CAP", vec!["REQ".into()])
                        .with_trailing(capabilities.join(" ")),
                    true,
                )
                .await?;
            }
            CapabilityAction::EndNegotiation | CapabilityAction::AuthenticationFailed { .. } => {
                self.write_uncorrelated(
                    framed,
                    OutboundMessage::new("CAP", vec!["END".into()]),
                    true,
                )
                .await?;
            }
            CapabilityAction::Authenticate(_)
            | CapabilityAction::SendAuthenticationPayload
            | CapabilityAction::None => {}
        }
        self.observe_protocol(&message, framed);
        self.observe_queried_motd(&message);
        let attribution = self.correlator.attribute(&message);
        let (origin, deduplicate_message) = self.history_origin(&message, &attribution);
        // Compare before reduction can replace our account, but retain the wire evidence.
        let identity = self.check_account(&message, origin);
        let cursor = self.record_inbound(&message, &attribution, origin, deduplicate_message);
        identity?;
        if let (Some(label), Some(cursor)) = (message.tag_value("label"), cursor.as_ref())
            && let Some(command_id) = self.command_labels.get(label)
        {
            self.command_first_events
                .entry(command_id.clone())
                .or_insert_with(|| cursor.clone());
        }
        if origin == EventOrigin::Live && message.tag_value("batch").is_none() {
            self.respond_to_ctcp(framed, &message).await?;
            self.observe_dcc_control(framed, &message).await;
        }
        for completion in self.correlator.ingest_attributed(&message, attribution) {
            self.finish_command(completion, cursor.clone());
        }
        self.drain_deferred(framed).await?;
        self.flush_event_reads(false);
        Ok(())
    }

    async fn handle_online_command(
        &mut self,
        command: AgentCommand,
        framed: &mut IrcFramed,
    ) -> Result<bool> {
        match command {
            AgentCommand::Execute {
                generation,
                request,
                completion,
            } => {
                if generation != *self.generation.borrow() {
                    let _ = completion.send(Err(GatewayError::InvalidMessage(
                        "connection or membership changed before write".into(),
                    )));
                } else if !completion.is_closed() {
                    self.execute(request, completion, framed).await?;
                }
            }
            AgentCommand::ReadEvents {
                cursor,
                limit,
                wait,
                query,
                completion,
            } => self.read_events(cursor, limit, wait, query, completion),
            AgentCommand::ReadRecent {
                limit,
                query,
                completion,
            } => {
                let _ = completion.send(self.journal.read_latest(limit, &query));
            }
            AgentCommand::TallyActivity {
                cursor,
                filters,
                inline_mentions,
                completion,
            } => {
                let _ = completion.send(self.tally_activity(
                    cursor.as_ref(),
                    &filters,
                    inline_mentions,
                ));
            }
            AgentCommand::Snapshot { completion } => {
                let _ = completion.send(self.snapshot());
            }
            AgentCommand::DccChatOpen {
                peer,
                reverse,
                completion,
            } => {
                let result = self.open_dcc_chat(framed, peer, reverse).await;
                let _ = completion.send(result);
            }
            AgentCommand::DccChatSend {
                session_id,
                text,
                completion,
            } => {
                let result = self.send_dcc_chat(&session_id, text).await;
                let _ = completion.send(result);
            }
            AgentCommand::DccSend {
                peer,
                source_path,
                filename,
                reverse,
                completion,
            } => {
                let result = self
                    .open_dcc_send(framed, peer, source_path, filename, reverse)
                    .await;
                let _ = completion.send(result);
            }
            AgentCommand::DccAccept {
                request,
                completion,
            } => {
                let result = self.accept_dcc(framed, request).await;
                let _ = completion.send(result);
            }
            AgentCommand::DccReject {
                session_id,
                completion,
            } => {
                let result = self.reject_dcc(&session_id);
                let _ = completion.send(result);
            }
            AgentCommand::DccCancel {
                session_id,
                completion,
            } => {
                let result = self.cancel_dcc(&session_id);
                let _ = completion.send(result);
            }
            AgentCommand::Disconnect { reason, completion } => {
                let quit = OutboundMessage::new("QUIT", Vec::new());
                let quit = reason.map_or(quit.clone(), |reason| quit.with_trailing(reason));
                let quit_sent = self.write_uncorrelated(framed, quit, true).await.is_ok();
                let _ = completion.send(Ok(DisconnectReceipt {
                    quit_sent,
                    dcc_sessions_closed: self.dcc.active_len(),
                }));
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn send_strategy(
        &self,
        message: &OutboundMessage,
        require_echo: bool,
        multiline: Option<&crate::irc::multiline::Batch>,
    ) -> Result<ResponseStrategy> {
        if require_echo {
            for capability in ["labeled-response", "echo-message", "message-tags"] {
                if !self.capabilities.is_active(capability) {
                    return Err(GatewayError::InvalidMessage(format!(
                        "require_echo requires negotiated {capability}"
                    )));
                }
            }
            let target = message
                .params
                .first()
                .ok_or_else(|| GatewayError::InvalidMessage("missing message target".into()))?;
            let destination = crate::irc::target::Target::parse_with(target, &self.isupport)
                .map_err(|error| GatewayError::InvalidMessage(error.to_string()))?;
            if destination.is_channel() && !self.is_joined(target) {
                return Err(GatewayError::InvalidMessage(
                    "require_echo requires confirmed channel membership".into(),
                ));
            }
        }
        if let Some(batch) = multiline {
            if require_echo && batch.line_count() + 2 > self.config.limits.replies_per_command {
                return Err(GatewayError::ResourceLimit(
                    "multiline echo would exceed the per-command reply limit".into(),
                ));
            }
            let text = message.trailing.as_deref().unwrap_or_default();
            if !crate::irc::multiline::Limits::negotiated(&self.protocol)
                .is_some_and(|limits| limits.allows(text, batch))
            {
                return Err(GatewayError::InvalidMessage(
                    "draft/multiline is unavailable or its limits changed".into(),
                ));
            }
            if self.capabilities.is_active("echo-message") {
                return Ok(ResponseStrategy::Batch {
                    expected_type: "draft/multiline",
                });
            }
        }
        Ok(strategy_for_message(message, &self.capabilities))
    }

    async fn execute(
        &mut self,
        request: ExecuteRequest,
        completion: oneshot::Sender<Result<CommandResult>>,
        framed: &mut IrcFramed,
    ) -> Result<()> {
        let timeout_limit = Duration::from_millis(self.config.limits.max_command_timeout_ms);
        if request.timeout.is_zero() || request.timeout > timeout_limit {
            let _ = completion.send(Err(GatewayError::InvalidMessage(format!(
                "timeout must be between 1 and {} milliseconds",
                timeout_limit.as_millis()
            ))));
            return Ok(());
        }
        let labeled = self.capabilities.is_active("labeled-response");
        let mut batch = None;
        let mut strict = false;
        let strategy = match &request.completion_mode {
            CompletionMode::Send {
                require_echo,
                multiline,
            } => {
                batch = multiline.as_ref();
                strict = *require_echo;
                match self.send_strategy(&request.message, strict, batch) {
                    Ok(strategy) => strategy,
                    Err(error) => {
                        let _ = completion.send(Err(error));
                        return Ok(());
                    }
                }
            }
            CompletionMode::Auto => strategy_for_message(&request.message, &self.capabilities),
            CompletionMode::Collect if labeled => ResponseStrategy::Ack,
            CompletionMode::Collect => {
                let _ = completion.send(Err(GatewayError::InvalidMessage(
                    "collect mode requires labeled-response".into(),
                )));
                return Ok(());
            }
            CompletionMode::FireAndForget => ResponseStrategy::Unconfirmed,
        };
        let history_busy = !labeled
            && !self.recovery.is_empty()
            && is_history_batch_kind(&request.message.command);
        if history_busy
            || !self
                .correlator
                .admits(&request.message.command, strategy, labeled)
        {
            if self.deferred_commands.len() >= self.config.limits.pending_commands {
                let _ = completion.send(Err(GatewayError::ResourceLimit(
                    "deferred command collector limit reached".into(),
                )));
            } else {
                self.deferred_commands.push_back((request, completion));
            }
            return Ok(());
        }

        let command_id = CommandId::new();
        let label = labeled.then(|| command_id.label());
        let now_ms = self.elapsed_ms();
        let pending = PendingCommand {
            command_id: command_id.clone(),
            agent_id: self.id.clone(),
            command: request.message.command.clone(),
            label: label.clone(),
            response: strategy,
            echo: (matches!(&request.completion_mode, CompletionMode::Send { .. })
                && !matches!(strategy, ResponseStrategy::Unconfirmed))
            .then(|| crate::irc::correlation::ExpectedEcho {
                message: request.message.clone(),
                strict,
            }),
            written: false,
            deadline_ms: now_ms.saturating_add(request.timeout.as_millis() as u64),
            warnings: Vec::new(),
            replies: Vec::new(),
        };
        if let Err(error) = self.correlator.register(pending) {
            let _ = completion.send(Err(GatewayError::ResourceLimit(error.to_string())));
            return Ok(());
        }
        self.pending_commands.insert(command_id.clone(), completion);
        if let Some(label) = &label {
            self.command_labels
                .insert(label.clone(), command_id.clone());
        }

        let budget = framed.codec().budget();
        let encoded = match batch {
            Some(batch) => batch.encode(&request.message, label.as_deref(), budget),
            None => crate::irc::wire::encode_with_label(&request.message, label.as_deref(), budget)
                .map(|line| vec![line]),
        };
        let Ok(frames) = encoded else {
            if let Some(done) = self.correlator.record_write(&command_id, false) {
                self.finish_command(done, None);
            }
            return Ok(());
        };
        for frame in &frames {
            framed.write_buffer_mut().extend_from_slice(frame);
        }
        let write = SinkExt::<OutboundFrame>::flush(framed);
        if !matches!(
            tokio::time::timeout(request.timeout, write).await,
            Ok(Ok(()))
        ) {
            if let Some(done) = self.correlator.write_interrupted(&command_id) {
                self.finish_command(done, None);
            }
            return Err(GatewayError::Indeterminate("IRC write interrupted".into()));
        }
        let mut outbound_batch = batch.map(|_| MultilineReader::default());
        for frame in frames {
            self.record_encoded_outbound(
                frame,
                label.as_deref(),
                Some(&command_id),
                outbound_batch.as_mut(),
            );
        }
        if let Some(done) = self.correlator.record_write(&command_id, true) {
            self.finish_command(done, None);
        }
        Ok(())
    }

    fn finish_command(&mut self, completion: Completion, cursor: Option<EventCursor>) {
        let retriable = completion.retriable();
        let first_event_cursor = self
            .command_first_events
            .remove(&completion.command_id)
            .or(cursor);
        if let Some(label) = &completion.label {
            self.command_labels.remove(label);
        }
        let Some(sender) = self.pending_commands.remove(&completion.command_id) else {
            return;
        };
        let semantic_result = (!completion.replies.is_empty()).then(|| {
            completion
                .replies
                .iter()
                .map(|message| project(message, &self.isupport))
                .collect()
        });
        let result = CommandResult {
            command_id: completion.command_id,
            agent_id: completion.agent_id,
            command: completion.command,
            outcome: completion.outcome,
            written: completion.outcome != crate::irc::correlation::CommandOutcome::NotWritten,
            acknowledged: completion.acknowledged,
            retriable,
            label: completion.label,
            replies: completion.replies,
            semantic_result,
            warnings: completion.warnings,
            first_event_cursor,
        };
        let _ = sender.send(Ok(result));
    }

    async fn drain_deferred(&mut self, framed: &mut IrcFramed) -> Result<()> {
        let attempts = self.deferred_commands.len();
        for _ in 0..attempts {
            let Some((request, completion)) = self.deferred_commands.pop_front() else {
                break;
            };
            if !completion.is_closed() {
                self.execute(request, completion, framed).await?;
            }
        }
        Ok(())
    }

    fn read_events(
        &mut self,
        cursor: Option<EventCursor>,
        limit: usize,
        wait: Duration,
        query: CursorQuery,
        completion: oneshot::Sender<Result<EventPage>>,
    ) {
        if limit == 0 || limit > self.config.limits.max_event_page_size {
            let _ = completion.send(Err(GatewayError::InvalidMessage(format!(
                "event limit must be between 1 and {}",
                self.config.limits.max_event_page_size
            ))));
            return;
        }
        let max_wait = Duration::from_millis(self.config.limits.max_event_wait_ms);
        if wait > max_wait {
            let _ = completion.send(Err(GatewayError::InvalidMessage(format!(
                "event wait must not exceed {} milliseconds",
                max_wait.as_millis()
            ))));
            return;
        }
        let page = self.journal.read(cursor.as_ref(), limit, &query);
        if !page.events.is_empty()
            || page.status != super::journal::CursorStatus::Current
            || wait.is_zero()
        {
            let _ = completion.send(Ok(page));
        } else if self.pending_event_reads.len() >= self.config.limits.pending_commands {
            let _ = completion.send(Err(GatewayError::ResourceLimit(
                "pending event-read limit reached".into(),
            )));
        } else {
            self.pending_event_reads.push(PendingEventRead {
                cursor,
                limit,
                query,
                deadline: Instant::now() + wait,
                completion,
            });
        }
    }

    /// Count what this agent's watches selected after a caller-owned cursor.
    ///
    /// Takes `&self`: unlike every read above it, this parks nothing, moves
    /// nothing, and cannot fail — which is the whole contract of an activity
    /// hint. The watch selections are folded here rather than by the caller
    /// because the server's advertised `CASEMAPPING` lives in this actor, so a
    /// hint's target keys agree with the watch's own matching by construction.
    fn tally_activity(
        &self,
        cursor: Option<&EventCursor>,
        filters: &[WatchFilter],
        inline_mentions: usize,
    ) -> ActivityTally {
        let case_mapping = self.isupport.case_mapping();
        let query = ActivityQuery {
            selections: filters
                .iter()
                .map(|filter| {
                    let mut selection = filter.cursor_query(case_mapping);
                    // Counts describe a conversation, so protocol bookkeeping a
                    // reader would never see is not unread anything.
                    selection.conversational_only = true;
                    selection
                })
                .collect(),
            case_mapping,
            inline_mentions,
        };
        self.journal.tally_after(cursor, &query)
    }

    fn flush_event_reads(&mut self, include_expired: bool) {
        let now = Instant::now();
        let mut pending = Vec::with_capacity(self.pending_event_reads.len());
        for read in self.pending_event_reads.drain(..) {
            let page = self
                .journal
                .read(read.cursor.as_ref(), read.limit, &read.query);
            if !page.events.is_empty()
                || page.status != super::journal::CursorStatus::Current
                || (include_expired && now >= read.deadline)
            {
                let _ = read.completion.send(Ok(page));
            } else if !read.completion.is_closed() {
                pending.push(read);
            }
        }
        self.pending_event_reads = pending;
    }

    fn tick(&mut self) {
        let cancelled: Vec<_> = self
            .pending_commands
            .iter()
            .filter(|(_, completion)| completion.is_closed())
            .map(|(command_id, _)| command_id.clone())
            .collect();
        for command_id in cancelled {
            if let Some(completion) = self.correlator.cancel(&command_id) {
                self.finish_command(completion, None);
            }
        }
        self.deferred_commands
            .retain(|(_, completion)| !completion.is_closed());
        for completion in self.correlator.tick(self.elapsed_ms()) {
            self.finish_command(completion, None);
        }
        let cutoff =
            Timestamp::now().saturating_sub(Duration::from_millis(self.config.dcc.offer_ttl_ms));
        let expired: Vec<_> = self
            .dcc
            .list()
            .into_iter()
            .filter(|session| {
                session.direction == DccDirection::Inbound
                    && session.state == DccState::Offered
                    && session.updated_at <= cutoff
            })
            .map(|session| session.id)
            .collect();
        for session_id in expired {
            if let Ok(session) =
                self.dcc
                    .transition(&session_id, DccState::Rejected, Timestamp::now())
            {
                self.notify_dcc_change(EventClass::DccRejected, &session);
            }
        }
        self.report_journal_pressure();
        self.flush_event_reads(true);
    }

    /// Journal a retention-pressure record when eviction has begun discarding
    /// events, and wake the resources that carry the accounting.
    ///
    /// This lives on the housekeeping tick rather than in the journal: a report
    /// is itself an event, so emitting it from the eviction loop would re-enter
    /// `push` while the journal is still over budget. Draining it here also
    /// means the report rate is bounded by the tick and by the journal's own
    /// rate limit, never by how fast events arrive.
    fn report_journal_pressure(&mut self) {
        let now = Timestamp::now();
        let Some(pressure) = self.journal.take_pressure_report(now) else {
            return;
        };
        tracing::warn!(
            agent_id = %self.id,
            evicted_events = pressure.evicted_events,
            evicted_bytes = pressure.evicted_bytes,
            evicted_since_previous_report = pressure.evicted_since_previous_report,
            retained_events = pressure.retained_events,
            max_events = pressure.max_events,
            "event journal is discarding records to stay inside its bounds"
        );
        let event = NewEvent {
            agent_id: self.id.clone(),
            direction: EventDirection::Internal,
            class: EventClass::JournalPressure,
            origin: EventOrigin::Gateway,
            verbosity: EventVerbosity::Semantic,
            target: None,
            server_time: None,
            received_at: now,
            correlation: EventCorrelation::default(),
            semantic: Some(EventPayload::Pressure(pressure)),
            wire: None,
            mentions_me: false,
            authored_by_me: false,
        };
        if self.journal.push(event).is_ok() {
            self.notify_journal_append();
            self.flush_event_reads(false);
        }
        // The same counters appear in `status`, so a client watching connection
        // health learns it is losing events without reading the stream at all.
        self.notify_resources(&["status"]);
    }

    /// Serve offline requests until reconnect, or until disconnect after a terminal error.
    ///
    /// The wait is bounded by the backoff, which a caller has no say in and
    /// which grows: a long poll parked here must still answer at *its* own
    /// deadline. So this carries the same housekeeping interval the connected
    /// loop does, and expires due reads on it. Without that, an
    /// `irc.events.read` with `wait_ms: 5000` issued a moment after the
    /// connection dropped would hang for the whole backoff — the caller asked
    /// for a bounded wait and would get an unbounded one.
    async fn wait_reconnect(&mut self, delay: Option<Duration>) -> ReconnectDecision {
        let sleep = tokio::time::sleep(delay.unwrap_or_default());
        tokio::pin!(sleep);
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = &mut sleep, if delay.is_some() => return ReconnectDecision::Reconnect,
                // Only the reads: every other pending obligation was already
                // failed when the connection was lost, and a command that
                // arrives now is refused immediately below rather than parked.
                _ = tick.tick() => self.flush_event_reads(true),
                command = self.commands.recv() => match command {
                    None => return ReconnectDecision::Shutdown,
                    Some(AgentCommand::Execute { completion, .. }) => {
                        let _ = completion.send(Err(GatewayError::NotConnected(self.id.clone())));
                    }
                    Some(AgentCommand::ReadEvents { cursor, limit, wait, query, completion }) => {
                        self.read_events(cursor, limit, wait, query, completion);
                    }
                    Some(AgentCommand::ReadRecent { limit, query, completion }) => {
                        let _ = completion.send(self.journal.read_latest(limit, &query));
                    }
                    Some(AgentCommand::TallyActivity { cursor, filters, inline_mentions, completion }) => {
                        let _ = completion.send(
                            self.tally_activity(cursor.as_ref(), &filters, inline_mentions),
                        );
                    }
                    Some(AgentCommand::Snapshot { completion }) => {
                        let _ = completion.send(self.snapshot());
                    }
                    Some(AgentCommand::DccChatOpen { completion, .. }
                    | AgentCommand::DccSend { completion, .. }) => {
                        let _ = completion.send(Err(GatewayError::NotConnected(self.id.clone())));
                    }
                    Some(AgentCommand::DccChatSend { session_id, text, completion }) => {
                        let result = self.send_dcc_chat(&session_id, text).await;
                        let _ = completion.send(result);
                    }
                    Some(AgentCommand::DccAccept { completion, .. }) => {
                        let _ = completion.send(Err(GatewayError::NotConnected(self.id.clone())));
                    }
                    Some(AgentCommand::DccReject { session_id, completion }) => {
                        let result = self.reject_dcc(&session_id);
                        let _ = completion.send(result);
                    }
                    Some(AgentCommand::DccCancel { session_id, completion }) => {
                        let result = self.cancel_dcc(&session_id);
                        let _ = completion.send(result);
                    }
                    Some(AgentCommand::Disconnect { completion, .. }) => {
                        let _ = completion.send(Ok(DisconnectReceipt {
                            quit_sent: false,
                            dcc_sessions_closed: self.dcc.active_len(),
                        }));
                        return ReconnectDecision::Shutdown;
                    }
                },
                Some(event) = self.dcc_event_rx.recv() => self.handle_dcc_runtime_event(event),
                Some(event) = self.dcc_chat_event_rx.recv() => self.handle_dcc_chat_event(event),
                else => return ReconnectDecision::Shutdown,
            }
        }
    }

    fn snapshot(&self) -> AgentSnapshot {
        // The newest window, not the oldest: once the journal retains more than
        // this many records a cursor-less `read` would hand back the start of
        // the buffer, which is the least useful end of it.
        let recent = self.journal.read_latest(
            self.config.limits.max_event_page_size.min(100),
            &RecentQuery::default(),
        );
        AgentSnapshot {
            state: self.state.borrow().clone(),
            protocol: self.protocol.clone(),
            line_budget: self.active_budget.into(),
            journal: self.journal.stats(),
            recent_events: recent,
            dcc_sessions: self.dcc.list(),
        }
    }

    fn reset_connection_protocol(&mut self) {
        self.isupport.reset();
        self.protocol = protocol_catalog();
        self.help_collector = HelpCollector::new();
        self.correlator.reset_connection();
        self.state
            .send_modify(|state| state.identity = Default::default());
        self.multiline = MultilineReader::default();
        self.recovery.clear();
        self.motd_query = None;
        self.active_budget = LineBudget::TRADITIONAL;
    }

    fn observe_protocol(&mut self, message: &WireMessage, framed: &mut IrcFramed) {
        if message.numeric() == Some(5) {
            self.isupport
                .apply_tokens(message.params.iter().skip(1).map(String::as_str));
            self.active_budget = self.isupport.line_budget();
            framed.codec_mut().set_budget(self.active_budget);
            self.correlator
                .set_case_mapping(self.isupport.case_mapping());
        }
        self.capabilities.publish_into(&mut self.protocol);
        self.protocol.isupport = self.isupport.tokens().clone();
        if let Some(response) = self.help_collector.apply(message) {
            self.protocol.record_help_response(&response);
            self.notify_resources(&["protocol"]);
        }
    }

    fn observe_queried_motd(&mut self, message: &WireMessage) {
        let Some(numeric) = message.numeric() else {
            return;
        };
        match numeric {
            375 => {
                self.motd_query = Some(MotdState {
                    source: Some(MotdSource::Query),
                    wire_replies: vec![message.clone()],
                    ..MotdState::default()
                });
            }
            372 => {
                let motd = self.motd_query.get_or_insert_with(|| MotdState {
                    source: Some(MotdSource::Query),
                    ..MotdState::default()
                });
                motd.lines
                    .push(message.trailing.clone().unwrap_or_default());
                motd.wire_replies.push(message.clone());
            }
            376 => {
                let mut motd = self.motd_query.take().unwrap_or_else(|| MotdState {
                    source: Some(MotdSource::Query),
                    ..MotdState::default()
                });
                motd.wire_replies.push(message.clone());
                motd.status = MotdStatus::Received;
                motd.text = motd.lines.join("\n");
                motd.received_at = Some(Timestamp::now());
                self.publish_queried_motd(motd);
            }
            422 => {
                let motd = MotdState {
                    status: MotdStatus::NotAvailable,
                    text: message.trailing.clone().unwrap_or_default(),
                    wire_replies: vec![message.clone()],
                    source: Some(MotdSource::Query),
                    received_at: Some(Timestamp::now()),
                    ..MotdState::default()
                };
                self.motd_query = None;
                self.publish_queried_motd(motd);
            }
            _ => {}
        }
    }

    fn publish_queried_motd(&mut self, motd: MotdState) {
        let now = Timestamp::now();
        let mut state = self.state.borrow().clone();
        state.motd = motd.clone();
        state.snapshot_at = now;
        self.state.send_replace(state);
        let _ = self.journal.push(NewEvent {
            agent_id: self.id.clone(),
            direction: EventDirection::Internal,
            class: EventClass::ServerMotd,
            origin: EventOrigin::Gateway,
            verbosity: EventVerbosity::Semantic,
            target: None,
            server_time: None,
            received_at: now,
            correlation: EventCorrelation::default(),
            semantic: Some(EventPayload::Motd(motd.clone())),
            wire: None,
            mentions_me: false,
            authored_by_me: false,
        });
        self.notify_resources(&["motd", "state", "events"]);
    }

    /// Advance only on a published message or an already published overlap.
    fn remember_message(
        &mut self,
        message: &WireMessage,
        origin: EventOrigin,
        message_id: Option<&str>,
        already_seen: bool,
    ) {
        if let Some(target) = message.params.first()
            && self.is_joined(target)
            && !message
                .tags
                .iter()
                .any(|tag| tag.key == "draft/chathistory-context")
        {
            let mapping = self.isupport.case_mapping();
            let key = mapping.fold(target);
            let server_time = message.tag_value("time").and_then(|time| time.parse().ok());
            let marker = if message.command.eq_ignore_ascii_case("TAGMSG") {
                None
            } else {
                HistoryReference::best(message_id, server_time).map(|reference| HistoryMarker {
                    reference,
                    server_time,
                })
            };
            if origin == EventOrigin::History {
                if let Some(recovery) = self.recovery.front_mut()
                    && mapping.same(target, &recovery.channel)
                    && let Some(page) = recovery.page.as_mut()
                {
                    page.count = page.count.saturating_add(1);
                    if let Some(marker) = marker {
                        page.contains_anchor |= self
                            .history_markers
                            .get(&key)
                            .is_some_and(|anchor| anchor.reference == marker.reference);
                        if recovery
                            .live
                            .as_ref()
                            .is_some_and(|live| live.reference == marker.reference)
                        {
                            recovery.live = None;
                        }
                        page.last = Some(marker);
                    }
                }
            } else if let Some(marker) = marker
                && !already_seen
                && self
                    .history_markers
                    .get(&key)
                    .is_none_or(|old| marker.advances(old))
            {
                if let Some(recovery) = self
                    .recovery
                    .iter_mut()
                    .find(|recovery| mapping.same(target, &recovery.channel))
                {
                    if recovery
                        .live
                        .as_ref()
                        .is_none_or(|old| marker.advances(old))
                    {
                        recovery.live = Some(marker);
                    }
                } else if self.ready.is_some()
                    || self.state.borrow().connection_state != ConnectionState::Registering
                {
                    self.history_markers.insert(key, marker);
                }
            }
        }

        if let Some(message_id) = message_id
            && !already_seen
        {
            self.seen_message_ids.insert(message_id.to_owned());
            self.seen_message_order.push_back(message_id.to_owned());
            while self.seen_message_order.len() > self.config.limits.event_count {
                if let Some(evicted) = self.seen_message_order.pop_front() {
                    self.seen_message_ids.remove(&evicted);
                }
            }
        }
    }

    fn remember_membership(
        &mut self,
        projection: &crate::irc::semantic::SemanticProjection,
        state: &AgentState,
    ) {
        let crate::irc::semantic::SemanticEvent::Membership {
            source,
            channel: Some(channel),
            subject,
            change,
            ..
        } = &projection.event
        else {
            return;
        };
        let own_nickname = state.identity.nickname.as_deref();
        let affected = subject.as_deref().unwrap_or(&source.name);
        if !own_nickname
            .is_some_and(|nickname| self.isupport.case_mapping().same(nickname, affected))
        {
            return;
        }
        match change {
            crate::irc::semantic::MembershipChange::Joined => {
                if !self
                    .registration
                    .channels
                    .iter()
                    .any(|known| known.same(channel, &self.isupport))
                {
                    self.registration.channels.insert(channel.clone());
                }
            }
            crate::irc::semantic::MembershipChange::Parted
            | crate::irc::semantic::MembershipChange::Kicked => {
                self.revoke_channel(channel.as_str())
            }
            crate::irc::semantic::MembershipChange::Invited
            | crate::irc::semantic::MembershipChange::Quit => {}
        }
    }

    fn revoke_channel(&mut self, channel: &str) {
        let mapping = self.isupport.case_mapping();
        self.registration
            .channels
            .retain(|known| !mapping.same(known.as_str(), channel));
        self.recovery
            .retain(|recovery| !mapping.same(&recovery.channel, channel));
        self.history_markers.remove(&mapping.fold(channel));
        self.generation
            .send_modify(|value| *value = value.wrapping_add(1));
        for (_, completion) in self.deferred_commands.drain(..) {
            let _ = completion.send(Err(GatewayError::InvalidMessage(
                "channel membership revoked before write".into(),
            )));
        }
    }

    fn record_inbound(
        &mut self,
        wire: &WireMessage,
        attribution: &MessageAttribution,
        origin: EventOrigin,
        deduplicate_message: bool,
    ) -> Option<EventCursor> {
        let recovery = origin == EventOrigin::History && deduplicate_message;
        let correlation = EventCorrelation {
            command_id: attribution.command_id().map(|id| id.as_str().to_owned()),
            label: attribution
                .label()
                .or_else(|| wire.tag_value("label"))
                .map(str::to_owned),
            role: if recovery {
                Some(CorrelationRole::Recovery)
            } else {
                attribution.command_id().map(|_| CorrelationRole::Response)
            },
        };
        let batch = wire.command.eq_ignore_ascii_case("BATCH");
        let frame = if attribution.invalid_batch {
            Frame::Invalid
        } else {
            self.multiline.feed(wire, &self.config.limits)
        };
        let (message, fragment) = match &frame {
            Frame::Complete(assembled) => (assembled.as_ref(), false),
            Frame::Single => (wire, batch && origin == EventOrigin::History),
            Frame::Invalid | Frame::Fragment => (wire, true),
        };
        let track = !fragment
            && deduplicate_message
            && matches!(
                message.command.to_ascii_uppercase().as_str(),
                "PRIVMSG" | "NOTICE" | "TAGMSG"
            );
        let message_id = message
            .tag_value("msgid")
            .filter(|id| !id.is_empty() && !id.contains(char::is_whitespace));
        let duplicate = track && message_id.is_some_and(|id| self.seen_message_ids.contains(id));
        if duplicate {
            self.remember_message(message, origin, message_id, true);
            return None;
        }
        let projection = (!fragment).then(|| project(message, &self.isupport));
        let class = projection
            .as_ref()
            .map_or(EventClass::ProtocolUnknown, |p| EventClass::from(p.class));
        let target = message.params.first().cloned();
        let mentions_me = projection.as_ref().is_some_and(|p| self.addresses_me(p));
        let authored_by_me = projection
            .as_ref()
            .is_some_and(|p| self.authored_by_me(p, origin));
        let event = NewEvent {
            agent_id: self.id.clone(),
            direction: EventDirection::Inbound,
            class,
            origin,
            verbosity: if fragment {
                EventVerbosity::Wire
            } else {
                EventVerbosity::Semantic
            },
            target,
            server_time: message.tag_value("time").and_then(|time| time.parse().ok()),
            received_at: Timestamp::now(),
            correlation,
            semantic: projection.clone().map(EventPayload::Irc),
            wire: Some(wire.clone()),
            mentions_me,
            authored_by_me,
        };
        let cursor = match self.journal.push(event) {
            Ok(cursor) => {
                self.notify_journal_append();
                Some(cursor)
            }
            Err(error) => {
                tracing::warn!(agent_id = %self.id, %error, "event journal rejected inbound record");
                None
            }
        };
        if track && cursor.is_some() {
            self.remember_message(message, origin, message_id, false);
        }
        if cursor.is_none() || matches!(frame, Frame::Invalid) {
            let reason = "incomplete playback: invalid batch or journal limit exceeded";
            if recovery && let Some(recovery) = self.recovery.pop_front() {
                self.history_gap(&recovery.channel, reason);
            } else if origin == EventOrigin::History
                && let Some(id) = attribution.command_id()
                && let Some(sender) = self.pending_commands.remove(id)
            {
                if let Some(done) = self.correlator.cancel(id) {
                    self.finish_command(done, None);
                }
                let _ = sender.send(Err(GatewayError::ResourceLimit(reason.into())));
            }
        }
        let Some(projection) = projection.filter(|_| origin == EventOrigin::Live) else {
            return cursor;
        };
        let previous = self.state.borrow().clone();
        let mut state = previous.clone();
        let mapping = self.isupport.case_mapping();
        if let Some(cursor) = &cursor {
            state.reduce(&projection, cursor.clone(), mapping, Timestamp::now());
        } else {
            // Even an oversized KICK must take effect before the next write.
            state.reduce_observed(&projection, mapping, Timestamp::now());
        }
        state.reduce_wire(message, &self.isupport);
        self.remember_membership(&projection, &state);
        let channels_changed = previous.channels != state.channels;
        let identity_changed = previous.identity != state.identity;
        if previous.identity.nickname != state.identity.nickname
            && let Some(nick) = state.identity.nickname.as_ref()
            && let Ok(nickname) = Nickname::new(nick.as_str())
        {
            self.correlator.set_nickname(nickname);
        }
        self.state.send_replace(state.clone());
        if channels_changed || identity_changed {
            self.notify_resources(&["state", "status"]);
        }
        if channels_changed {
            self.notify_changed_channels(&previous.channels, &state.channels);
        }
        cursor
    }

    fn history_origin(
        &mut self,
        message: &WireMessage,
        attribution: &MessageAttribution,
    ) -> (EventOrigin, bool) {
        if attribution.command().is_some_and(|command| {
            is_history_batch_kind(command) || command.eq_ignore_ascii_case("SEARCH")
        }) || attribution.has_batch_kind("soju.im/search")
        {
            return (EventOrigin::History, false);
        }
        let history =
            attribution.has_batch_kind("chathistory") || attribution.has_batch_kind("history");
        let ordinary = if history {
            (EventOrigin::History, false)
        } else {
            (EventOrigin::Live, true)
        };
        let Some(recovery) = self.recovery.front_mut() else {
            return ordinary;
        };
        let Some(page) = recovery.page.as_mut() else {
            return ordinary;
        };
        let owns_reply = match message.tag_value("label") {
            Some(label) if page.label.as_deref() != Some(label) => return ordinary,
            Some(_) => true,
            None if page.label.is_none() => message.tag_value("batch").is_none(),
            None => page
                .wrapper
                .as_ref()
                .is_some_and(|outer| attribution.batch_ids().any(|id| id == outer)),
        };
        if !history {
            if message.command.eq_ignore_ascii_case("BATCH")
                && attribution
                    .direct_batch_kind()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("labeled-response"))
                && let Some(reference) = message.params.first()
            {
                if let Some(id) = reference.strip_prefix('+')
                    && message.tag_value("label").is_some()
                {
                    page.wrapper = Some(id.to_owned());
                } else if reference
                    .strip_prefix('-')
                    .is_some_and(|id| page.wrapper.as_deref() == Some(id))
                {
                    page.wrapper = None;
                }
            }
            if attribution.command_id().is_none()
                && message.command.eq_ignore_ascii_case("FAIL")
                && message
                    .params
                    .first()
                    .is_some_and(|command| command.eq_ignore_ascii_case("CHATHISTORY"))
                && owns_reply
                && message
                    .params
                    .iter()
                    .skip(2)
                    .find(|arg| self.isupport.is_channel(arg))
                    .map_or(page.label.is_some(), |target| {
                        self.isupport.case_mapping().same(target, &recovery.channel)
                    })
                && let Some(recovery) = self.recovery.pop_front()
            {
                self.history_gap(&recovery.channel, "CHATHISTORY rejected");
            }
            return ordinary;
        }
        if !attribution.invalid_batch
            && message.command.eq_ignore_ascii_case("BATCH")
            && let Some(reference) = message.params.first()
            && attribution
                .direct_batch_kind()
                .is_some_and(is_history_batch_kind)
        {
            if let Some(id) = reference.strip_prefix('+')
                && page.batch.is_none()
                && attribution.has_batch_kind("chathistory")
                && owns_reply
                && message.final_field(2).is_some_and(|target| {
                    self.isupport
                        .case_mapping()
                        .same(&target, &recovery.channel)
                })
            {
                page.batch = Some(id.to_owned());
                page.end = message.tags.iter().any(|tag| {
                    matches!(
                        tag.key.as_str(),
                        "draft/chathistory-end" | "chathistory-end"
                    )
                });
            } else if let Some(id) = reference.strip_prefix('-')
                && page.batch.as_deref() == Some(id)
            {
                self.finish_history_page();
                return (EventOrigin::History, false);
            }
        }
        let automatic = attribution
            .batch_ids()
            .any(|id| page.batch.as_deref() == Some(id));
        (EventOrigin::History, automatic)
    }

    fn record_outbound(
        &mut self,
        message: &OutboundMessage,
        label: Option<&str>,
        command_id: Option<&CommandId>,
    ) {
        let Ok(encoded) = crate::irc::wire::encode_with_label(message, label, self.active_budget)
        else {
            return;
        };
        self.record_encoded_outbound(encoded, label, command_id, None);
    }

    fn record_encoded_outbound(
        &mut self,
        encoded: bytes::Bytes,
        label: Option<&str>,
        command_id: Option<&CommandId>,
        batch: Option<&mut MultilineReader>,
    ) {
        let without_crlf = encoded.slice(..encoded.len().saturating_sub(2));
        let Ok(wire) = WireMessage::parse(without_crlf) else {
            return;
        };
        let frame = batch.map_or(Frame::Single, |reader| {
            reader.feed(&wire, &self.config.limits)
        });
        let message = match &frame {
            Frame::Complete(assembled) => assembled.as_ref(),
            Frame::Single | Frame::Fragment | Frame::Invalid => &wire,
        };
        let is_message = matches!(
            message.command.to_ascii_uppercase().as_str(),
            "PRIVMSG" | "NOTICE" | "TAGMSG"
        );
        let fragment = matches!(frame, Frame::Fragment | Frame::Invalid);
        let wire_only = fragment || (is_message && self.capabilities.is_active("echo-message"));
        let projection = (!fragment).then(|| project(message, &self.isupport));
        let event = NewEvent {
            agent_id: self.id.clone(),
            direction: EventDirection::Outbound,
            class: projection
                .as_ref()
                .map_or(EventClass::ProtocolUnknown, |p| EventClass::from(p.class)),
            origin: if is_message && !wire_only {
                EventOrigin::Synthetic
            } else {
                EventOrigin::Live
            },
            verbosity: if wire_only {
                EventVerbosity::Wire
            } else {
                EventVerbosity::Semantic
            },
            target: message.params.first().cloned(),
            server_time: None,
            received_at: Timestamp::now(),
            correlation: EventCorrelation {
                command_id: command_id.map(|id| id.as_str().to_owned()),
                label: label.map(str::to_owned),
                role: Some(CorrelationRole::Request),
            },
            semantic: projection.filter(|_| !wire_only).map(EventPayload::Irc),
            wire: Some(wire),
            mentions_me: false,
            authored_by_me: true,
        };
        if self.journal.push(event).is_ok() {
            self.notify_journal_append();
            self.flush_event_reads(false);
        }
    }

    fn record_malformed(&mut self, frame: InboundFrame) {
        let InboundFrame::Malformed(malformed) = frame else {
            return;
        };
        let semantic = EventPayload::MalformedLine(MalformedLine {
            reason: malformed.reason,
            observed_bytes_base64: STANDARD.encode(malformed.observed_bytes),
        });
        let event = NewEvent {
            agent_id: self.id.clone(),
            direction: EventDirection::Inbound,
            class: EventClass::ProtocolUnknown,
            origin: EventOrigin::Live,
            verbosity: EventVerbosity::Wire,
            target: None,
            server_time: None,
            received_at: Timestamp::now(),
            correlation: EventCorrelation::default(),
            semantic: Some(semantic),
            wire: None,
            mentions_me: false,
            authored_by_me: false,
        };
        if self.journal.push(event).is_ok() {
            self.notify_journal_append();
        }
    }

    fn set_connection_state(&mut self, connection: ConnectionState, error: Option<String>) {
        let now = Timestamp::now();
        let mut state = self.state.borrow().clone();
        state.set_connection_state(connection, now);
        if connection == ConnectionState::TerminalError {
            state.identity.account = None;
            state.reconnect = ReconnectState::default();
        }
        state.last_error = error;
        if state.channels.is_empty() {
            self.notify_changed_channels(&self.state.borrow().channels, &state.channels);
        }
        // Degradation is the transition an operator has to be able to find in a
        // trace without a client attached, so it is logged at a level that
        // survives a default filter and carries the detail callers see in
        // `last_error`.
        if matches!(
            connection,
            ConnectionState::Reconnecting | ConnectionState::TerminalError
        ) {
            tracing::warn!(
                agent_id = %self.id,
                connection_state = ?connection,
                detail = state.last_error.as_deref().unwrap_or("none"),
                "IRC connection degraded"
            );
        } else {
            tracing::debug!(
                agent_id = %self.id,
                connection_state = ?connection,
                "IRC connection state changed"
            );
        }
        self.state.send_replace(state);
        let event = NewEvent {
            agent_id: self.id.clone(),
            direction: EventDirection::Internal,
            class: EventClass::ConnectionLifecycle,
            origin: EventOrigin::Gateway,
            verbosity: EventVerbosity::Semantic,
            target: None,
            server_time: None,
            received_at: now,
            correlation: EventCorrelation::default(),
            semantic: Some(EventPayload::Connection(ConnectionEvent {
                state: connection,
            })),
            wire: None,
            mentions_me: false,
            authored_by_me: false,
        };
        let _ = self.journal.push(event);
        self.notify_journal_append();
        self.notify_resources(&["status", "state"]);
    }

    fn finish_registration(&mut self, nickname: &Nickname, motd: &MotdState) {
        self.correlator.set_nickname(nickname.clone());
        self.capabilities.publish_into(&mut self.protocol);
        let now = Timestamp::now();
        let mut state = self.state.borrow().clone();
        state.registered = true;
        state.history_gaps.clear();
        state.identity.real_name = Some(self.registration.real_name.clone());
        state.motd = motd.clone();
        state.snapshot_at = now;
        state.last_error = None;
        self.state.send_replace(state);
        let event = NewEvent {
            agent_id: self.id.clone(),
            direction: EventDirection::Internal,
            class: EventClass::ServerMotd,
            origin: EventOrigin::Gateway,
            verbosity: EventVerbosity::Semantic,
            target: None,
            server_time: None,
            received_at: now,
            correlation: EventCorrelation::default(),
            semantic: Some(EventPayload::Motd(motd.clone())),
            wire: None,
            mentions_me: false,
            authored_by_me: false,
        };
        if self.journal.push(event).is_ok() {
            // Invalidate matching watches as well as the broad event resource.
            // Attention watches use this filtered URI as the host's model-wake
            // signal when a reconnect delivers a changed MOTD or protocol.
            self.notify_journal_append();
        }
        self.notify_resources(&["status", "state", "motd", "protocol"]);
    }

    fn is_joined(&self, channel: &str) -> bool {
        self.state
            .borrow()
            .channels
            .get(&self.isupport.case_mapping().fold(channel))
            .is_some_and(|state| state.joined)
    }

    async fn restore_channels(&mut self, framed: &mut IrcFramed, source: MotdSource) -> Result<()> {
        let mapping = self.isupport.case_mapping();
        let channels: BTreeMap<_, _> = self
            .registration
            .channels
            .iter()
            .map(|channel| (mapping.fold(channel.as_str()), channel.to_string()))
            .collect();
        if source == MotdSource::Reconnect {
            // Freeze every resume point before the first JOIN can deliver live traffic.
            for (key, channel) in &channels {
                self.recovery.push_back(HistoryRecovery {
                    channel: channel.clone(),
                    implicit_snapshot: false,
                    after: self.history_markers.get(key).cloned(),
                    live: None,
                    pages: 0,
                    page: None,
                });
            }
        }
        let mut implicit = BTreeSet::new();
        for channel in channels.values() {
            if !self.is_joined(channel)
                && self
                    .registration
                    .channels
                    .iter()
                    .any(|known| mapping.same(known.as_str(), channel))
            {
                self.write_uncorrelated(
                    framed,
                    OutboundMessage::new("JOIN", vec![channel.clone()]),
                    true,
                )
                .await?;
                if let Some(reason) = self.await_join(framed, channel, &mut implicit).await? {
                    if source == MotdSource::Initial {
                        return Err(GatewayError::Registration {
                            message: reason,
                            attempted_nicknames: Vec::new(),
                        });
                    }
                    self.revoke_channel(channel);
                    self.state.send_modify(|state| {
                        state.channels.remove(&mapping.fold(channel));
                        state.last_error = Some(reason);
                    });
                    self.history_gap(channel, "rejoin denied");
                }
            }
        }
        if source == MotdSource::Reconnect {
            // Interleave resync with playback instead of queuing every MODE ahead of page one.
            for recovery in &mut self.recovery {
                recovery.implicit_snapshot = implicit.contains(&mapping.fold(&recovery.channel));
            }
        } else {
            for (key, channel) in channels {
                if !self.is_joined(&channel) {
                    return Err(GatewayError::Registration {
                        message: format!("membership of {channel} revoked during autojoin"),
                        attempted_nicknames: Vec::new(),
                    });
                }
                self.sync_channel(framed, &channel, implicit.contains(&key))
                    .await?;
            }
        }
        Ok(())
    }

    async fn sync_channel(
        &mut self,
        framed: &mut IrcFramed,
        channel: &str,
        implicit: bool,
    ) -> Result<()> {
        let commands: &[&str] = if implicit {
            &["MODE"]
        } else {
            &["NAMES", "TOPIC", "MODE"]
        };
        for &command in commands {
            self.write_uncorrelated(
                framed,
                OutboundMessage::new(command, vec![channel.to_owned()]),
                true,
            )
            .await?;
        }
        Ok(())
    }

    async fn await_join(
        &mut self,
        framed: &mut IrcFramed,
        channel: &str,
        implicit: &mut BTreeSet<String>,
    ) -> Result<Option<String>> {
        while let Some(frame) = framed.next().await {
            let frame = frame.map_err(|source| GatewayError::io("read JOIN response", source))?;
            let InboundFrame::Message(message) = frame else {
                self.record_malformed(frame);
                continue;
            };
            let rejection = match message.numeric() {
                Some(366) => {
                    if let Some(target) = message.params.get(1)
                        && self.is_joined(target)
                        && message.tag_value("batch").is_none()
                    {
                        implicit.insert(self.isupport.case_mapping().fold(target));
                    }
                    None
                }
                Some(numeric @ 400..=599)
                    if message.params.get(1).is_some_and(|target| {
                        self.isupport.case_mapping().same(channel, target)
                            || target.eq_ignore_ascii_case("JOIN")
                    }) =>
                {
                    Some(format!("JOIN {channel} rejected with {numeric}"))
                }
                _ if message.command.eq_ignore_ascii_case("FAIL")
                    && message
                        .params
                        .first()
                        .is_some_and(|cmd| cmd.eq_ignore_ascii_case("JOIN")) =>
                {
                    Some(format!("JOIN {channel} rejected with FAIL"))
                }
                _ => None,
            };
            self.handle_inbound(framed, *message).await?;
            if rejection.is_some() || self.is_joined(channel) {
                return Ok(rejection);
            }
        }
        Err(GatewayError::NotConnected(self.id.clone()))
    }

    async fn recover_history(&mut self, framed: &mut IrcFramed) -> Result<()> {
        let Some(recovery) = self.recovery.front() else {
            return Ok(());
        };
        if let Some(page) = &recovery.page {
            let timeout_ms = self.config.limits.max_command_timeout_ms.min(5_000);
            if page.sent.elapsed() >= Duration::from_millis(timeout_ms)
                && let Some(expired) = self.recovery.pop_front()
            {
                self.history_gap(&expired.channel, "CHATHISTORY page timed out");
            }
            return Ok(());
        }
        let channel = recovery.channel.clone();
        if !self.is_joined(&channel) {
            self.recovery.pop_front();
            return Ok(());
        }
        let pages = recovery.pages;
        let (mode, selector) = match &recovery.after {
            Some(marker) => ("AFTER", marker.reference.to_wire()),
            None => ("LATEST", "*".into()),
        };
        if pages == 0 {
            self.sync_channel(framed, &channel, recovery.implicit_snapshot)
                .await?;
        }
        if !self.capabilities.is_active("chathistory") || !self.capabilities.is_active("batch") {
            self.recovery.pop_front();
            self.history_gap(&channel, "CHATHISTORY unavailable");
            return Ok(());
        }
        let server_limit = self
            .isupport
            .token("CHATHISTORY")
            .and_then(|token| token.value.as_deref())
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|limit| *limit > 0)
            .unwrap_or(100);
        let limit = server_limit
            .min(self.config.limits.max_event_page_size)
            .min(self.config.limits.event_count)
            .clamp(1, 100);
        if pages >= self.config.limits.event_count.div_ceil(limit).min(64) {
            self.recovery.pop_front();
            self.history_gap(&channel, "CHATHISTORY page limit reached");
            return Ok(());
        }
        let params = vec![mode.into(), channel.clone(), selector, limit.to_string()];
        let query = OutboundMessage::new("CHATHISTORY", params);
        let label = self
            .capabilities
            .is_active("labeled-response")
            .then(|| CommandId::new().label());
        if let Err(error) = self
            .write_labeled(framed, query, true, label.as_deref())
            .await
        {
            if matches!(error, GatewayError::InvalidMessage(_)) {
                self.recovery.pop_front();
                self.history_gap(&channel, "CHATHISTORY selector cannot be encoded");
                return Ok(());
            }
            return Err(error);
        }
        if let Some(recovery) = self.recovery.front_mut() {
            recovery.pages += 1;
            recovery.page = Some(HistoryPage {
                sent: Instant::now(),
                label,
                wrapper: None,
                batch: None,
                limit,
                end: false,
                count: 0,
                last: None,
                contains_anchor: false,
            });
        }
        Ok(())
    }

    fn finish_history_page(&mut self) {
        let Some(mut recovery) = self.recovery.pop_front() else {
            return;
        };
        let Some(page) = recovery.page.take() else {
            return;
        };
        let key = self.isupport.case_mapping().fold(&recovery.channel);
        if recovery.after.is_some() && page.count == 0 && !page.end {
            // Some servers return an untagged empty batch for an expired ID.
            // Verify it in the retained tail instead of declaring continuity.
            recovery.after = None;
            self.recovery.push_front(recovery);
            return;
        }
        let advances = page.last.as_ref().is_some_and(|last| {
            recovery
                .after
                .as_ref()
                .is_none_or(|after| last.advances(after))
        });
        if let Some(last) = &page.last
            && advances
        {
            self.history_markers.insert(key.clone(), last.clone());
        }
        if recovery.after.is_none() {
            if recovery.pages > 1 && !page.contains_anchor {
                self.history_gap(&recovery.channel, "CHATHISTORY anchor no longer available");
            } else if recovery.pages == 1 && page.count >= page.limit && !page.end {
                self.history_gap(&recovery.channel, "no anchor before retained history page");
            }
        } else if !page.end && page.count > 0 && !advances {
            self.history_gap(&recovery.channel, "CHATHISTORY cursor did not advance");
            return;
        } else if !page.end && page.count >= page.limit {
            recovery.after = page.last;
            self.recovery.push_front(recovery);
            return;
        }
        if let Some(live) = recovery.live
            && self
                .history_markers
                .get(&key)
                .is_none_or(|old| live.advances(old))
        {
            self.history_markers.insert(key, live);
        }
    }

    fn history_gap(&mut self, channel: &str, reason: &str) {
        let now = Timestamp::now();
        let key = self.isupport.case_mapping().fold(channel);
        self.state.send_modify(|state| {
            state.history_gaps.insert(key, reason.to_owned());
            state.snapshot_at = now;
        });
        let event = NewEvent {
            agent_id: self.id.clone(),
            direction: EventDirection::Internal,
            class: EventClass::ConnectionLifecycle,
            origin: EventOrigin::Gateway,
            verbosity: EventVerbosity::Semantic,
            target: Some(channel.to_owned()),
            server_time: None,
            received_at: now,
            correlation: EventCorrelation::default(),
            semantic: Some(EventPayload::HistoryGap {
                history_gap: reason.to_owned(),
            }),
            wire: None,
            mentions_me: false,
            authored_by_me: false,
        };
        if self.journal.push(event).is_ok() {
            self.notify_journal_append();
            self.flush_event_reads(false);
        }
        self.notify_resources(&["state", "status"]);
    }

    async fn write_uncorrelated(
        &mut self,
        framed: &mut IrcFramed,
        message: OutboundMessage,
        observable: bool,
    ) -> Result<()> {
        self.write_labeled(framed, message, observable, None).await
    }

    async fn write_labeled(
        &mut self,
        framed: &mut IrcFramed,
        message: OutboundMessage,
        observable: bool,
        label: Option<&str>,
    ) -> Result<()> {
        tokio::time::timeout(
            Duration::from_millis(self.config.limits.max_command_timeout_ms),
            framed.send(OutboundFrame {
                message: message.clone(),
                label: label.map(str::to_owned),
            }),
        )
        .await
        .map_err(|_| GatewayError::Indeterminate("the IRC write deadline elapsed".into()))?
        .map_err(map_codec_error)?;
        if observable {
            self.record_outbound(&message, label, None);
        }
        Ok(())
    }

    async fn send_pong(&mut self, framed: &mut IrcFramed, ping: &WireMessage) -> Result<()> {
        let mut pong = OutboundMessage::new("PONG", ping.params.clone());
        pong.trailing.clone_from(&ping.trailing);
        self.write_uncorrelated(framed, pong, true).await
    }

    fn bootstrap_reply(reply: &WireMessage, expected: &str) -> Option<CapabilityAction> {
        if reply.parse_status != crate::irc::wire::ParseStatus::Complete
            || reply
                .prefix
                .as_ref()
                .is_none_or(|prefix| prefix.user.is_some() || prefix.host.is_some())
        {
            return None;
        }
        match (reply.command.as_str(), reply.params.as_slice()) {
            ("REGISTER", [status, name]) if status == "SUCCESS" && name == expected => {
                Some(CapabilityAction::EndNegotiation)
            }
            ("FAIL", [command, code, name])
                if command == "REGISTER" && code == "ACCOUNT_EXISTS" && name == expected =>
            {
                Some(CapabilityAction::Authenticate(SaslMechanism::Plain))
            }
            _ => None,
        }
    }

    fn check_account(&self, message: &WireMessage, origin: EventOrigin) -> Result<()> {
        let Some(sasl) = self
            .registration
            .sasl
            .as_ref()
            .filter(|_| origin == EventOrigin::Live)
        else {
            return Ok(());
        };
        let mapping = self.isupport.case_mapping();
        let state = self.state.borrow();
        let reported = match message.numeric() {
            Some(901) => None,
            Some(900) => message.params.get(2),
            _ if message.command.eq_ignore_ascii_case("ACCOUNT")
                && message.prefix.as_ref().is_some_and(|prefix| {
                    state
                        .identity
                        .nickname
                        .as_deref()
                        .is_some_and(|nick| mapping.same(nick, &prefix.name))
                }) =>
            {
                message.params.first().or(message.trailing.as_ref())
            }
            _ => return Ok(()),
        };
        let expected = state.identity.account.as_deref().unwrap_or(&sasl.username);
        if reported.is_some_and(|name| name != "*" && mapping.same(name, expected)) {
            return Ok(());
        }
        Err(GatewayError::Authentication(
            "configured IRC account was lost".into(),
        ))
    }

    async fn send_sasl_payload(
        &mut self,
        framed: &mut IrcFramed,
        sasl: Option<&crate::config::ResolvedSasl>,
    ) -> Result<()> {
        let sasl = sasl.ok_or_else(|| {
            GatewayError::Configuration("SASL was negotiated without configured credentials".into())
        })?;
        let payload = STANDARD.encode(format!(
            "\0{}\0{}",
            sasl.username,
            sasl.password.expose_secret()
        ));
        for chunk in payload.as_bytes().chunks(400) {
            let chunk = std::str::from_utf8(chunk)
                .expect("base64 is ASCII")
                .to_owned();
            self.write_uncorrelated(
                framed,
                OutboundMessage::new("AUTHENTICATE", vec![chunk]),
                false,
            )
            .await?;
        }
        if payload.len().is_multiple_of(400) {
            self.write_uncorrelated(
                framed,
                OutboundMessage::new("AUTHENTICATE", vec!["+".into()]),
                false,
            )
            .await?;
        }
        Ok(())
    }

    /// Publish the scheduled reconnect attempt, or clear it after recovery.
    ///
    /// `next_attempt_at` is the only field that tells a caller *when* the relay
    /// will try again; `delay_ms` alone leaves it guessing how much of the wait
    /// has already elapsed since it read the resource. A zero delay means the
    /// backoff sequence was reset, so both fields clear together.
    fn update_reconnect_state(&mut self, attempt: u32, delay: Duration) {
        let now = Timestamp::now();
        let mut state = self.state.borrow().clone();
        state.reconnect.attempt = attempt;
        state.reconnect.delay_ms = (!delay.is_zero()).then_some(delay.as_millis() as u64);
        state.reconnect.next_attempt_at = scheduled_attempt_at(now, delay);
        state.snapshot_at = now;
        let scheduled = state.reconnect.next_attempt_at.map(Timestamp::to_rfc3339);
        tracing::info!(
            agent_id = %self.id,
            attempt,
            delay_ms = delay.as_millis() as u64,
            next_attempt_at = scheduled.as_deref().unwrap_or("none"),
            "reconnect schedule updated"
        );
        self.state.send_replace(state);
        self.notify_resources(&["status"]);
    }

    async fn open_dcc_chat(
        &mut self,
        framed: &mut IrcFramed,
        peer: String,
        reverse: bool,
    ) -> Result<DccSession> {
        validate_peer(&peer)?;
        self.dcc.ensure_capacity().map_err(dcc_manager_error)?;
        let now = Timestamp::now();
        let mut session = DccSession::offered(DccKind::Chat, DccDirection::Outbound, &peer, now);
        session.reverse = reverse;
        let mut ordinary_listener = None;
        let offer = if reverse {
            let token = uuid::Uuid::new_v4().simple().to_string();
            session.token = Some(token.clone());
            DccOffer::Chat {
                address: "0".into(),
                port: 0,
                token: Some(token),
            }
        } else {
            let listener = bind_listener(&self.config.dcc, &self.config.irc).await?;
            session.endpoint = Some(listener.advertised_endpoint);
            ordinary_listener = Some(listener.listener);
            DccOffer::Chat {
                address: encode_address(listener.advertised_endpoint.ip()),
                port: listener.advertised_endpoint.port(),
                token: None,
            }
        };
        self.dcc
            .insert(session.clone())
            .map_err(dcc_manager_error)?;
        if let Err(error) = self.send_dcc_offer(framed, &peer, offer).await {
            let _ = self
                .dcc
                .fail(&session.id, error.to_string(), Timestamp::now());
            self.cancel_dcc_runtime(&session.id);
            return Err(error);
        }
        // Start the deadline only after the IRC offer is written so the peer
        // receives the complete configured acceptance window.
        if let Some(listener) = ordinary_listener {
            self.spawn_chat_connection(
                session.id.clone(),
                accept_offer(listener, offer_accept_timeout(&self.config.dcc)),
            );
        }
        self.notify_dcc_change(EventClass::DccChatOffered, &session);
        Ok(session)
    }

    async fn send_dcc_chat(&mut self, session_id: &DccSessionId, text: String) -> Result<()> {
        let session = self.dcc.get(session_id).map_err(dcc_manager_error)?;
        if session.kind != DccKind::Chat || session.state != DccState::Active {
            return Err(GatewayError::Dcc(format!(
                "DCC CHAT session {session_id} is not active"
            )));
        }
        let handle = self.dcc_chat_handles.get(session_id).ok_or_else(|| {
            GatewayError::Dcc(format!("DCC CHAT runtime is missing for {session_id}"))
        })?;
        handle
            .send(text)
            .await
            .map_err(|error| GatewayError::Dcc(error.to_string()))
    }

    async fn open_dcc_send(
        &mut self,
        framed: &mut IrcFramed,
        peer: String,
        source_path: PathBuf,
        advertised_filename: Option<String>,
        reverse: bool,
    ) -> Result<DccSession> {
        validate_peer(&peer)?;
        self.dcc.ensure_capacity().map_err(dcc_manager_error)?;
        let metadata = dcc_source_metadata(&source_path).await?;
        let filename = advertised_filename.unwrap_or_else(|| {
            source_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("download")
                .to_owned()
        });
        validate_filename(&filename).map_err(|error| GatewayError::Dcc(error.to_string()))?;
        let now = Timestamp::now();
        let mut session = DccSession::offered(DccKind::Send, DccDirection::Outbound, &peer, now);
        session.reverse = reverse;
        session.filename = Some(filename.clone());
        session.local_path = Some(source_path.clone());
        session.total_bytes = Some(metadata.len());
        let mut ordinary_listener = None;
        let offer = if reverse {
            let token = uuid::Uuid::new_v4().simple().to_string();
            session.token = Some(token.clone());
            DccOffer::Send {
                filename,
                address: "0".into(),
                port: 0,
                size: Some(metadata.len()),
                token: Some(token),
            }
        } else {
            let listener = bind_listener(&self.config.dcc, &self.config.irc).await?;
            session.endpoint = Some(listener.advertised_endpoint);
            ordinary_listener = Some(listener.listener);
            DccOffer::Send {
                filename,
                address: encode_address(listener.advertised_endpoint.ip()),
                port: listener.advertised_endpoint.port(),
                size: Some(metadata.len()),
                token: None,
            }
        };
        self.dcc
            .insert(session.clone())
            .map_err(dcc_manager_error)?;
        if let Err(error) = self.send_dcc_offer(framed, &peer, offer).await {
            let _ = self
                .dcc
                .fail(&session.id, error.to_string(), Timestamp::now());
            self.cancel_dcc_runtime(&session.id);
            return Err(error);
        }
        // Start the deadline only after the IRC offer is written so the peer
        // receives the complete configured acceptance window.
        if let Some(listener) = ordinary_listener {
            let (resume_tx, resume_rx) = watch::channel(0);
            self.dcc_resume_offsets
                .insert(session.id.clone(), resume_tx);
            self.spawn_send_transfer(
                session.id.clone(),
                accept_offer(listener, offer_accept_timeout(&self.config.dcc)),
                source_path,
                resume_rx,
            );
        }
        self.notify_dcc_change(EventClass::DccTransferOffered, &session);
        Ok(session)
    }

    async fn accept_dcc(
        &mut self,
        framed: &mut IrcFramed,
        request: DccAcceptRequest,
    ) -> Result<DccSession> {
        let session = self
            .dcc
            .get(&request.session_id)
            .map_err(dcc_manager_error)?
            .clone();
        if session.direction != DccDirection::Inbound || session.state != DccState::Offered {
            return Err(GatewayError::Dcc(format!(
                "DCC session {} is not an incoming offer",
                request.session_id
            )));
        }
        let destination = match session.kind {
            DccKind::Chat => None,
            DccKind::Send => Some(
                self.resolve_dcc_destination(request.destination.as_ref().ok_or_else(|| {
                    GatewayError::Dcc(
                        "a receive root and destination are required for DCC SEND".into(),
                    )
                })?)
                .await?,
            ),
        };
        let stream = if session.reverse {
            let listener = bind_listener(&self.config.dcc, &self.config.irc).await?;
            let endpoint = listener.advertised_endpoint;
            let offer = match session.kind {
                DccKind::Chat => DccOffer::Chat {
                    address: encode_address(endpoint.ip()),
                    port: endpoint.port(),
                    token: session.token.clone(),
                },
                DccKind::Send => DccOffer::Send {
                    filename: session
                        .filename
                        .clone()
                        .unwrap_or_else(|| "download".into()),
                    address: encode_address(endpoint.ip()),
                    port: endpoint.port(),
                    size: session.total_bytes,
                    token: session.token.clone(),
                },
            };
            self.send_dcc_offer(framed, &session.peer, offer).await?;
            self.dcc
                .get_mut(&request.session_id)
                .map_err(dcc_manager_error)?
                .endpoint = Some(endpoint);
            DirectSetup::Accept(listener.listener)
        } else {
            let endpoint = session.endpoint.ok_or_else(|| {
                GatewayError::Dcc("incoming DCC offer has no usable endpoint".into())
            })?;
            DirectSetup::Connect(endpoint)
        };
        if let Some(destination) = &destination {
            let session = self
                .dcc
                .get_mut(&request.session_id)
                .map_err(dcc_manager_error)?;
            session.local_path = Some(destination.path());
            session.receive_root = Some(destination.root().to_owned());
            session.receive_path = Some(destination.relative_path());
        }
        self.dcc
            .transition(&request.session_id, DccState::Connecting, Timestamp::now())
            .map_err(dcc_manager_error)?;

        match session.kind {
            DccKind::Chat => match stream {
                DirectSetup::Accept(listener) => self.spawn_chat_connection(
                    request.session_id.clone(),
                    accept_offer(listener, offer_accept_timeout(&self.config.dcc)),
                ),
                DirectSetup::Connect(endpoint) => self.spawn_chat_connection(
                    request.session_id.clone(),
                    connect_direct(endpoint, self.dcc_connect_timeout()),
                ),
            },
            DccKind::Send => {
                let destination = destination.expect("DCC SEND destination validated above");
                let expected = session.total_bytes;
                match stream {
                    DirectSetup::Accept(listener) => self.spawn_receive_transfer(
                        request.session_id.clone(),
                        accept_offer(listener, offer_accept_timeout(&self.config.dcc)),
                        destination,
                        request.conflict,
                        expected,
                    ),
                    DirectSetup::Connect(endpoint) => self.spawn_receive_transfer(
                        request.session_id.clone(),
                        connect_direct(endpoint, self.dcc_connect_timeout()),
                        destination,
                        request.conflict,
                        expected,
                    ),
                }
            }
        }
        self.notify_resources(&["dcc"]);
        self.dcc
            .get(&request.session_id)
            .cloned()
            .map_err(dcc_manager_error)
    }

    fn reject_dcc(&mut self, session_id: &DccSessionId) -> Result<DccSession> {
        let session = self.dcc.get(session_id).map_err(dcc_manager_error)?;
        if session.state.is_terminal() {
            return Ok(session.clone());
        }
        if session.state != DccState::Offered {
            return Err(GatewayError::Dcc(format!(
                "only an offered DCC session can be rejected: {session_id}"
            )));
        }
        self.cancel_dcc_runtime(session_id);
        let session = self
            .dcc
            .transition(session_id, DccState::Rejected, Timestamp::now())
            .map_err(dcc_manager_error)?;
        self.notify_dcc_change(EventClass::DccRejected, &session);
        Ok(session)
    }

    fn cancel_dcc(&mut self, session_id: &DccSessionId) -> Result<DccSession> {
        let session = self.dcc.get(session_id).map_err(dcc_manager_error)?;
        if session.state.is_terminal() {
            return Ok(session.clone());
        }
        self.cancel_dcc_runtime(session_id);
        let session = self
            .dcc
            .transition(session_id, DccState::Cancelled, Timestamp::now())
            .map_err(dcc_manager_error)?;
        self.notify_dcc_change(EventClass::DccCancelled, &session);
        Ok(session)
    }

    /// Turn a caller's root name and relative path into a directory this
    /// process holds open plus the file to create inside it.
    ///
    /// The root name is looked up in configuration here, at the boundary, and
    /// never carried further: everything downstream works from the resolved
    /// capability, so no later code can be handed a path that only claims to be
    /// beneath a root.
    async fn resolve_dcc_destination(&self, choice: &ReceiveChoice) -> Result<ReceiveDestination> {
        let root = self.config.dcc.receive_root(&choice.root).ok_or_else(|| {
            GatewayError::Dcc(format!(
                "unknown DCC receive root {:?}; configured roots are {}",
                choice.root,
                self.config.dcc.receive_root_names().join(", ")
            ))
        })?;
        ReceiveDestination::resolve(&root, &choice.path)
            .await
            .map_err(|error| GatewayError::Dcc(error.to_string()))
    }

    fn incoming_offer_limit_reached(&self, peer: &str) -> bool {
        self.dcc
            .list()
            .into_iter()
            .filter(|session| {
                session.direction == DccDirection::Inbound
                    && session.state == DccState::Offered
                    && self.isupport.case_mapping().same(&session.peer, peer)
            })
            .count()
            >= self.config.dcc.max_offers_per_peer
    }

    fn record_dcc_offer_limit(&mut self, peer: &str) {
        self.record_dcc_event(
            EventClass::DccFailed,
            Some(peer.to_owned()),
            EventPayload::DccFailure(DccFailure {
                peer: None,
                error: format!(
                    "incoming DCC offer limit reached for peer ({})",
                    self.config.dcc.max_offers_per_peer
                ),
            }),
        );
    }

    async fn respond_to_ctcp(
        &mut self,
        framed: &mut IrcFramed,
        message: &WireMessage,
    ) -> Result<()> {
        if !message.command.eq_ignore_ascii_case("PRIVMSG") {
            return Ok(());
        }
        let Some(target) = message.params.first() else {
            return Ok(());
        };
        let Some(own_nickname) = self.state.borrow().identity.nickname.clone() else {
            return Ok(());
        };
        if !self.isupport.case_mapping().same(target, &own_nickname) {
            return Ok(());
        }
        let Some(peer) = message.prefix.as_ref().map(|prefix| prefix.name.clone()) else {
            return Ok(());
        };
        if self.isupport.case_mapping().same(&peer, &own_nickname) {
            return Ok(());
        }
        let Some(query) = message.trailing.as_deref().and_then(CtcpMessage::parse) else {
            return Ok(());
        };
        let reply_body = match query.command.as_str() {
            "CLIENTINFO" => Some(Some("ACTION CLIENTINFO DCC PING TIME VERSION".into())),
            "PING" => Some(query.body),
            "TIME" => Some(Some(Timestamp::now().to_rfc3339())),
            "VERSION" => Some(Some(format!("rmcp-irc/{}", env!("CARGO_PKG_VERSION")))),
            // ACTION is content and DCC has its own negotiation path. Unknown
            // CTCP remains observable without inventing a reply.
            "ACTION" | "DCC" => None,
            _ => None,
        };
        let Some(body) = reply_body else {
            return Ok(());
        };
        let reply = CtcpMessage {
            command: query.command,
            body,
        }
        .encode()
        .map_err(|error| GatewayError::InvalidMessage(error.to_string()))?;
        self.write_uncorrelated(
            framed,
            OutboundMessage::new("NOTICE", vec![peer]).with_trailing(reply),
            true,
        )
        .await
    }

    async fn observe_dcc_control(&mut self, framed: &mut IrcFramed, message: &WireMessage) {
        if !message.command.eq_ignore_ascii_case("PRIVMSG") {
            return;
        }
        let Some(target) = message.params.first() else {
            return;
        };
        let Some(own_nickname) = self.state.borrow().identity.nickname.clone() else {
            return;
        };
        if !self.isupport.case_mapping().same(target, &own_nickname) {
            // DCC negotiation is only meaningful as a direct message. In
            // particular, a channel message must not consume offer capacity.
            return;
        }
        let Some(ctcp) = message.trailing.as_deref().and_then(CtcpMessage::parse) else {
            return;
        };
        if ctcp.command != "DCC" {
            return;
        }
        let Some(peer) = message.prefix.as_ref().map(|prefix| prefix.name.clone()) else {
            return;
        };
        if self
            .state
            .borrow()
            .identity
            .nickname
            .as_deref()
            .is_some_and(|nickname| self.isupport.case_mapping().same(&peer, nickname))
        {
            // `echo-message` reflects our outbound CTCP. It confirms the IRC
            // write but must never be reinterpreted as a peer's inbound offer.
            return;
        }
        let parsed = ctcp
            .body
            .as_deref()
            .ok_or_else(|| GatewayError::Dcc("DCC CTCP has no body".into()))
            .and_then(|body| {
                DccOffer::parse(body).map_err(|error| GatewayError::Dcc(error.to_string()))
            });
        let offer = match parsed {
            Ok(offer) => offer,
            Err(error) => {
                self.record_dcc_event(
                    EventClass::DccFailed,
                    None,
                    EventPayload::DccFailure(DccFailure {
                        peer: Some(peer.clone()),
                        error: error.to_string(),
                    }),
                );
                return;
            }
        };
        match offer {
            DccOffer::Chat {
                address,
                port,
                token,
            } => {
                if port != 0
                    && let Some(id) = self.reverse_session(&peer, DccKind::Chat, token.as_deref())
                {
                    match parse_endpoint(&address, port, self.config.dcc.allow_private_addresses) {
                        Ok(endpoint) => {
                            if let Ok(session) = self.dcc.get_mut(&id) {
                                session.endpoint = Some(endpoint);
                            }
                            self.spawn_chat_connection(
                                id,
                                connect_direct(endpoint, self.dcc_connect_timeout()),
                            );
                        }
                        Err(error) => self.fail_dcc(&id, error.to_string()),
                    }
                    return;
                }
                let mut session = DccSession::offered(
                    DccKind::Chat,
                    DccDirection::Inbound,
                    peer,
                    Timestamp::now(),
                );
                session.reverse = port == 0;
                session.token = token;
                if port != 0 {
                    match parse_endpoint(&address, port, self.config.dcc.allow_private_addresses) {
                        Ok(endpoint) => session.endpoint = Some(endpoint),
                        Err(error) => {
                            self.record_dcc_event(
                                EventClass::DccFailed,
                                None,
                                EventPayload::DccFailure(DccFailure {
                                    peer: None,
                                    error: error.to_string(),
                                }),
                            );
                            return;
                        }
                    }
                }
                if self.incoming_offer_limit_reached(&session.peer) {
                    self.record_dcc_offer_limit(&session.peer);
                    return;
                }
                if let Err(error) = self.dcc.insert(session.clone()) {
                    self.record_dcc_event(
                        EventClass::DccFailed,
                        Some(session.peer.clone()),
                        EventPayload::DccFailure(DccFailure {
                            peer: None,
                            error: dcc_manager_error(error).to_string(),
                        }),
                    );
                    return;
                }
                self.notify_dcc_change(EventClass::DccChatOffered, &session);
                if self.config.dcc.automatic_accept_chat {
                    let request = DccAcceptRequest {
                        session_id: session.id.clone(),
                        destination: None,
                        conflict: DestinationConflict::Fail,
                    };
                    if let Err(error) = self.accept_dcc(framed, request).await {
                        self.fail_dcc(&session.id, error.to_string());
                    }
                }
            }
            DccOffer::Send {
                filename,
                address,
                port,
                size,
                token,
            } => {
                if port != 0
                    && let Some(id) = self.reverse_session(&peer, DccKind::Send, token.as_deref())
                {
                    match parse_endpoint(&address, port, self.config.dcc.allow_private_addresses) {
                        Ok(endpoint) => {
                            let source = self.dcc.get(&id).ok().and_then(|s| s.local_path.clone());
                            if let Some(source) = source {
                                if let Ok(session) = self.dcc.get_mut(&id) {
                                    session.endpoint = Some(endpoint);
                                }
                                let (resume_tx, resume_rx) = watch::channel(0);
                                self.dcc_resume_offsets.insert(id.clone(), resume_tx);
                                self.spawn_send_transfer(
                                    id,
                                    connect_direct(endpoint, self.dcc_connect_timeout()),
                                    source,
                                    resume_rx,
                                );
                            }
                        }
                        Err(error) => self.fail_dcc(&id, error.to_string()),
                    }
                    return;
                }
                let mut session = DccSession::offered(
                    DccKind::Send,
                    DccDirection::Inbound,
                    peer,
                    Timestamp::now(),
                );
                session.reverse = port == 0;
                session.token = token;
                session.filename = Some(filename);
                session.total_bytes = size;
                if size.is_some_and(|size| size > self.config.dcc.max_transfer_bytes) {
                    self.record_dcc_event(
                        EventClass::DccFailed,
                        Some(session.peer.clone()),
                        EventPayload::DccFailure(DccFailure {
                            peer: None,
                            error: format!(
                                "DCC SEND exceeds the configured {}-byte limit",
                                self.config.dcc.max_transfer_bytes
                            ),
                        }),
                    );
                    return;
                }
                if port != 0 {
                    match parse_endpoint(&address, port, self.config.dcc.allow_private_addresses) {
                        Ok(endpoint) => session.endpoint = Some(endpoint),
                        Err(error) => {
                            self.record_dcc_event(
                                EventClass::DccFailed,
                                None,
                                EventPayload::DccFailure(DccFailure {
                                    peer: None,
                                    error: error.to_string(),
                                }),
                            );
                            return;
                        }
                    }
                }
                if self.incoming_offer_limit_reached(&session.peer) {
                    self.record_dcc_offer_limit(&session.peer);
                    return;
                }
                if let Err(error) = self.dcc.insert(session.clone()) {
                    self.record_dcc_event(
                        EventClass::DccFailed,
                        Some(session.peer.clone()),
                        EventPayload::DccFailure(DccFailure {
                            peer: None,
                            error: dcc_manager_error(error).to_string(),
                        }),
                    );
                    return;
                }
                self.notify_dcc_change(EventClass::DccTransferOffered, &session);
                if self.config.dcc.automatic_accept_send {
                    // Nobody is present to choose, so this takes the default
                    // root and the offered filename — which negotiation has
                    // already reduced to a single ordinary component.
                    let destination = session.filename.as_ref().map(|filename| ReceiveChoice {
                        root: self.config.dcc.default_receive_root().name,
                        path: PathBuf::from(filename),
                    });
                    let request = DccAcceptRequest {
                        session_id: session.id.clone(),
                        destination,
                        conflict: DestinationConflict::Fail,
                    };
                    if let Err(error) = self.accept_dcc(framed, request).await {
                        self.fail_dcc(&session.id, error.to_string());
                    }
                }
            }
            DccOffer::Resume {
                filename,
                port,
                position,
                token,
            } => {
                if let Some(id) = self.resume_session(&filename, port, token.as_deref(), position) {
                    if let Some(offset) = self.dcc_resume_offsets.get(&id) {
                        offset.send_replace(position);
                    }
                    let accept = DccOffer::Accept {
                        filename,
                        port,
                        position,
                        token,
                    };
                    if let Some(peer) = self.dcc.get(&id).ok().map(|session| session.peer.clone())
                        && let Err(error) = self.send_dcc_offer(framed, &peer, accept).await
                    {
                        self.fail_dcc(&id, error.to_string());
                    }
                }
            }
            DccOffer::Accept { .. } => {
                // The outbound sender resumes after answering RESUME; ACCEPT
                // remains observable on the IRC wire.
            }
        }
    }

    fn reverse_session(
        &self,
        peer: &str,
        kind: DccKind,
        token: Option<&str>,
    ) -> Option<DccSessionId> {
        self.dcc.list().into_iter().find_map(|session| {
            (session.direction == DccDirection::Outbound
                && session.reverse
                && session.kind == kind
                && session.peer.eq_ignore_ascii_case(peer)
                && session.token.as_deref() == token
                && !session.state.is_terminal())
            .then_some(session.id)
        })
    }

    fn resume_session(
        &self,
        filename: &str,
        port: u16,
        token: Option<&str>,
        position: u64,
    ) -> Option<DccSessionId> {
        self.dcc.list().into_iter().find_map(|session| {
            (session.direction == DccDirection::Outbound
                && session.kind == DccKind::Send
                && session.filename.as_deref() == Some(filename)
                && session
                    .endpoint
                    .is_some_and(|endpoint| endpoint.port() == port)
                && session.token.as_deref() == token
                && session.total_bytes.is_some_and(|total| position <= total)
                && !session.state.is_terminal())
            .then_some(session.id)
        })
    }

    async fn send_dcc_offer(
        &mut self,
        framed: &mut IrcFramed,
        peer: &str,
        offer: DccOffer,
    ) -> Result<()> {
        let text = offer
            .encode_ctcp()
            .map_err(|error| GatewayError::Dcc(error.to_string()))?;
        self.write_uncorrelated(
            framed,
            OutboundMessage::new("PRIVMSG", vec![peer.to_owned()]).with_trailing(text),
            true,
        )
        .await
    }

    fn spawn_chat_connection<F>(&mut self, session_id: DccSessionId, connection: F)
    where
        F: Future<Output = Result<TcpStream>> + Send + 'static,
    {
        let cancellation = CancellationToken::new();
        let child = cancellation.clone();
        let events = self.dcc_events.clone();
        let event_id = session_id.clone();
        let task = tokio::spawn(async move {
            let result = tokio::select! {
                () = child.cancelled() => return,
                result = connection => result,
            };
            let event = match result {
                Ok(stream) => DccRuntimeEvent::ChatConnected {
                    session_id: event_id.clone(),
                    stream,
                },
                Err(error) => DccRuntimeEvent::Failed {
                    session_id: event_id.clone(),
                    error: error.to_string(),
                },
            };
            let _ = events.send(event).await;
        });
        self.install_dcc_task(session_id, cancellation, task);
    }

    fn spawn_send_transfer<F>(
        &mut self,
        session_id: DccSessionId,
        connection: F,
        source: PathBuf,
        resume: watch::Receiver<u64>,
    ) where
        F: Future<Output = Result<TcpStream>> + Send + 'static,
    {
        let cancellation = CancellationToken::new();
        let child = cancellation.clone();
        let events = self.dcc_events.clone();
        let event_id = session_id.clone();
        let buffer = self.config.dcc.transfer_buffer_bytes;
        let idle_timeout = Duration::from_millis(self.config.dcc.idle_timeout_ms);
        let queue = self.config.limits.command_queue;
        let task = tokio::spawn(async move {
            let stream = match tokio::select! {
                () = child.cancelled() => return,
                result = connection => result,
            } {
                Ok(stream) => stream,
                Err(error) => {
                    let _ = events
                        .send(DccRuntimeEvent::Failed {
                            session_id: event_id,
                            error: error.to_string(),
                        })
                        .await;
                    return;
                }
            };
            let _ = events
                .send(DccRuntimeEvent::TransferConnected {
                    session_id: event_id.clone(),
                })
                .await;
            let (progress_tx, mut progress_rx) = mpsc::channel(queue);
            let transfer = send_file(
                stream,
                event_id.clone(),
                &source,
                TransferOptions {
                    resume_offset: *resume.borrow(),
                    buffer_bytes: buffer,
                    idle_timeout,
                    progress: Some(progress_tx),
                },
            );
            tokio::pin!(transfer);
            loop {
                tokio::select! {
                    () = child.cancelled() => return,
                    progress = progress_rx.recv() => {
                        if let Some(progress) = progress {
                            let _ = events.try_send(DccRuntimeEvent::TransferProgress(progress));
                        }
                    }
                    result = &mut transfer => {
                        let event = match result {
                            Ok(transferred_bytes) => DccRuntimeEvent::TransferCompleted {
                                session_id: event_id.clone(),
                                received: None,
                                transferred_bytes,
                            },
                            Err(error) => DccRuntimeEvent::Failed {
                                session_id: event_id.clone(),
                                error: error.to_string(),
                            },
                        };
                        let _ = events.send(event).await;
                        return;
                    }
                }
            }
        });
        self.install_dcc_task(session_id, cancellation, task);
    }

    fn spawn_receive_transfer<F>(
        &mut self,
        session_id: DccSessionId,
        connection: F,
        destination: ReceiveDestination,
        conflict: DestinationConflict,
        expected_bytes: Option<u64>,
    ) where
        F: Future<Output = Result<TcpStream>> + Send + 'static,
    {
        let cancellation = CancellationToken::new();
        let child = cancellation.clone();
        let events = self.dcc_events.clone();
        let event_id = session_id.clone();
        let buffer = self.config.dcc.transfer_buffer_bytes;
        let idle_timeout = Duration::from_millis(self.config.dcc.idle_timeout_ms);
        let max_bytes = self.config.dcc.max_transfer_bytes;
        let queue = self.config.limits.command_queue;
        let task = tokio::spawn(async move {
            let stream = match tokio::select! {
                () = child.cancelled() => return,
                result = connection => result,
            } {
                Ok(stream) => stream,
                Err(error) => {
                    let _ = events
                        .send(DccRuntimeEvent::Failed {
                            session_id: event_id,
                            error: error.to_string(),
                        })
                        .await;
                    return;
                }
            };
            let _ = events
                .send(DccRuntimeEvent::TransferConnected {
                    session_id: event_id.clone(),
                })
                .await;
            let (progress_tx, mut progress_rx) = mpsc::channel(queue);
            let transfer = receive_file(
                stream,
                event_id.clone(),
                destination,
                ReceiveOptions {
                    conflict,
                    expected_size: expected_bytes,
                    max_bytes,
                    transfer: TransferOptions {
                        resume_offset: 0,
                        buffer_bytes: buffer,
                        idle_timeout,
                        progress: Some(progress_tx),
                    },
                },
            );
            tokio::pin!(transfer);
            loop {
                tokio::select! {
                    () = child.cancelled() => return,
                    progress = progress_rx.recv() => {
                        if let Some(progress) = progress {
                            let _ = events.try_send(DccRuntimeEvent::TransferProgress(progress));
                        }
                    }
                    result = &mut transfer => {
                        let event = match result {
                            Ok(received) => DccRuntimeEvent::TransferCompleted {
                                session_id: event_id.clone(),
                                transferred_bytes: received.bytes,
                                received: Some(received),
                            },
                            Err(error) => DccRuntimeEvent::Failed {
                                session_id: event_id.clone(),
                                error: error.to_string(),
                            },
                        };
                        let _ = events.send(event).await;
                        return;
                    }
                }
            }
        });
        self.install_dcc_task(session_id, cancellation, task);
    }

    fn install_dcc_task(
        &mut self,
        session_id: DccSessionId,
        cancellation: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    ) {
        self.cancel_dcc_runtime(&session_id);
        self.dcc_cancellations
            .insert(session_id.clone(), cancellation);
        self.dcc_tasks.insert(session_id, task);
    }

    fn cancel_dcc_runtime(&mut self, session_id: &DccSessionId) {
        if let Some(cancellation) = self.dcc_cancellations.remove(session_id) {
            cancellation.cancel();
        }
        if let Some(task) = self.dcc_tasks.remove(session_id) {
            task.abort();
        }
        if let Some(handle) = self.dcc_chat_handles.remove(session_id) {
            handle.cancel();
        }
        self.dcc_resume_offsets.remove(session_id);
    }

    fn handle_dcc_runtime_event(&mut self, event: DccRuntimeEvent) {
        match event {
            DccRuntimeEvent::ChatConnected { session_id, stream } => {
                self.dcc_tasks.remove(&session_id);
                self.dcc_cancellations.remove(&session_id);
                if self
                    .transition_connected(&session_id, DccState::Active)
                    .is_err()
                {
                    return;
                }
                match spawn_chat(
                    stream,
                    session_id.clone(),
                    self.config.dcc.chat_queue,
                    self.config.dcc.chat_line_bytes,
                    Duration::from_millis(self.config.dcc.idle_timeout_ms),
                    self.dcc_chat_events.clone(),
                ) {
                    Ok((handle, task)) => {
                        self.dcc_chat_handles.insert(session_id.clone(), handle);
                        self.dcc_tasks.insert(session_id.clone(), task);
                        if let Ok(session) = self.dcc.get(&session_id).cloned() {
                            self.notify_dcc_change(EventClass::DccConnected, &session);
                        }
                    }
                    Err(error) => self.fail_dcc(&session_id, error.to_string()),
                }
            }
            DccRuntimeEvent::TransferConnected { session_id } => {
                let transition = self.transition_connected(&session_id, DccState::Transferring);
                if let Ok(session) = transition {
                    self.notify_dcc_change(EventClass::DccConnected, &session);
                }
            }
            DccRuntimeEvent::TransferProgress(progress) => {
                if let Ok(session) = self.dcc.update_progress(
                    &progress.session_id,
                    progress.transferred_bytes,
                    Timestamp::now(),
                ) {
                    self.record_dcc_event(
                        EventClass::DccTransferProgress,
                        Some(session.peer.clone()),
                        EventPayload::DccProgress(progress.clone()),
                    );
                    self.notify_resources(&["dcc"]);
                }
            }
            DccRuntimeEvent::TransferCompleted {
                session_id,
                received,
                transferred_bytes,
            } => {
                if let Some(received) = received
                    && let Ok(session) = self.dcc.get_mut(&session_id)
                {
                    // A conflict rename settles the committed name only here,
                    // so the reported destination has to be restated rather
                    // than left as the one acceptance planned.
                    session.local_path = Some(received.path);
                    session.receive_root = Some(received.root);
                    session.receive_path = Some(received.relative_path);
                }
                let _ = self
                    .dcc
                    .update_progress(&session_id, transferred_bytes, Timestamp::now());
                if let Ok(session) =
                    self.dcc
                        .transition(&session_id, DccState::Completed, Timestamp::now())
                {
                    self.notify_dcc_change(EventClass::DccTransferCompleted, &session);
                }
                self.dcc_tasks.remove(&session_id);
                self.dcc_cancellations.remove(&session_id);
                self.dcc_resume_offsets.remove(&session_id);
            }
            DccRuntimeEvent::Failed { session_id, error } => self.fail_dcc(&session_id, error),
        }
    }

    fn handle_dcc_chat_event(&mut self, event: DccChatEvent) {
        match event {
            DccChatEvent::Inbound(line) => {
                let peer = self
                    .dcc
                    .get(&line.session_id)
                    .ok()
                    .map(|session| session.peer.clone());
                self.record_dcc_event(
                    EventClass::DccChatMessage,
                    peer,
                    EventPayload::DccChatMessage(DccChatMessage {
                        session_id: line.session_id.clone(),
                        direction: EventDirection::Inbound,
                        text: line.text.clone(),
                    }),
                );
            }
            DccChatEvent::Outbound(line) => {
                let peer = self
                    .dcc
                    .get(&line.session_id)
                    .ok()
                    .map(|session| session.peer.clone());
                self.record_dcc_event(
                    EventClass::DccChatMessage,
                    peer,
                    EventPayload::DccChatMessage(DccChatMessage {
                        session_id: line.session_id.clone(),
                        direction: EventDirection::Outbound,
                        text: line.text.clone(),
                    }),
                );
            }
            DccChatEvent::Closed(session_id) => {
                if let Ok(session) =
                    self.dcc
                        .transition(&session_id, DccState::Completed, Timestamp::now())
                {
                    self.notify_dcc_change(EventClass::DccChatClosed, &session);
                }
                self.cancel_dcc_runtime(&session_id);
            }
            DccChatEvent::Failed { session_id, error } => self.fail_dcc(&session_id, error),
        }
    }

    fn transition_connected(
        &mut self,
        session_id: &DccSessionId,
        active_state: DccState,
    ) -> std::result::Result<DccSession, crate::dcc::manager::DccManagerError> {
        if self.dcc.get(session_id)?.state == DccState::Offered {
            self.dcc
                .transition(session_id, DccState::Connecting, Timestamp::now())?;
        }
        self.dcc
            .transition(session_id, active_state, Timestamp::now())
    }

    fn fail_dcc(&mut self, session_id: &DccSessionId, error: String) {
        self.cancel_dcc_runtime(session_id);
        if let Ok(session) = self.dcc.fail(session_id, &error, Timestamp::now()) {
            self.notify_dcc_change(EventClass::DccFailed, &session);
        }
    }

    fn notify_dcc_change(&mut self, class: EventClass, session: &DccSession) {
        self.record_dcc_event(
            class,
            Some(session.peer.clone()),
            EventPayload::DccSession(session.clone()),
        );
        self.notify_resources(&["dcc"]);
    }

    fn record_dcc_event(
        &mut self,
        class: EventClass,
        target: Option<String>,
        semantic: EventPayload,
    ) {
        // A direct chat line has a real direction relative to the gateway: it is
        // received from or sent toward a DCC peer, exactly as `EventDirection`
        // documents. Surface that instead of the gateway-internal default the
        // lifecycle transitions (offer, connect, close, transfer progress) keep.
        // This is what lets an inbound peer line qualify for model attention;
        // without it the `DccChatMessage` arm of the attention filter sits behind
        // an `Inbound`-only gate it can never satisfy, so a chatting agent is
        // never woken by its peer. The agent's own outbound line is marked
        // authored-by-me so it does not wake the agent with its own words.
        let (direction, authored_by_me) = match &semantic {
            EventPayload::DccChatMessage(message) => match message.direction {
                EventDirection::Outbound => (EventDirection::Outbound, true),
                _ => (EventDirection::Inbound, false),
            },
            _ => (EventDirection::Internal, false),
        };
        let event = NewEvent {
            agent_id: self.id.clone(),
            direction,
            class,
            origin: EventOrigin::Gateway,
            verbosity: EventVerbosity::Semantic,
            target,
            server_time: None,
            received_at: Timestamp::now(),
            correlation: EventCorrelation::default(),
            semantic: Some(semantic),
            wire: None,
            mentions_me: false,
            authored_by_me,
        };
        if self.journal.push(event).is_ok() {
            self.notify_journal_append();
            self.flush_event_reads(false);
        }
    }

    /// Whether an inbound projection is addressed to this agent's current
    /// nickname. Returns false before registration, when no nickname is known.
    fn addresses_me(&self, projection: &crate::irc::semantic::SemanticProjection) -> bool {
        let state = self.state.borrow();
        let Some(nickname) = state.identity.nickname.as_deref() else {
            return false;
        };
        addresses_nickname(&projection.event, nickname, self.isupport.case_mapping())
    }

    /// Whether the agent itself wrote the line this projection came from.
    ///
    /// With `echo-message` negotiated the server sends the agent's own message
    /// back as ordinary inbound traffic, so direction alone cannot tell the
    /// agent's own words from anybody else's.
    fn authored_by_me(
        &self,
        projection: &crate::irc::semantic::SemanticProjection,
        origin: EventOrigin,
    ) -> bool {
        let Some(source) = projection.event.source() else {
            return false;
        };
        let state = self.state.borrow();
        let mapping = self.isupport.case_mapping();
        // Multiple agents may share SASL. On playback the nickname may also have changed hands.
        state
            .identity
            .nickname
            .as_deref()
            .is_some_and(|nick| mapping.same(nick, &source.name))
            && (origin != EventOrigin::History
                || state
                    .identity
                    .account
                    .as_deref()
                    .zip(source.account.as_deref())
                    .is_some_and(|(own, sender)| mapping.same(own, sender)))
    }

    fn dcc_connect_timeout(&self) -> Duration {
        Duration::from_millis(self.config.dcc.connect_timeout_ms)
    }

    fn fail_pending_commands(&mut self, reason: String) {
        let ids: Vec<_> = self.pending_commands.keys().cloned().collect();
        for id in ids {
            if let Some(completion) = self.correlator.cancel(&id) {
                self.finish_command(completion, None);
            }
        }
        for (_, completion) in self.deferred_commands.drain(..) {
            let _ = completion.send(Err(GatewayError::NotConnected(self.id.clone())));
        }
        tracing::debug!(agent_id = %self.id, %reason, "failed pending commands on connection loss");
    }

    fn close_dcc_sessions(&mut self) {
        let active: Vec<_> = self
            .dcc
            .list()
            .into_iter()
            .filter(|session| !session.state.is_terminal())
            .map(|session| session.id)
            .collect();
        for session_id in active {
            let _ = self.cancel_dcc(&session_id);
        }
    }

    fn finish_shutdown(&mut self) {
        self.fail_pending_commands("actor shutdown".into());
        self.close_dcc_sessions();
        for read in self.pending_event_reads.drain(..) {
            let _ = read
                .completion
                .send(Err(GatewayError::ActorStopped(self.id.clone())));
        }
        self.set_connection_state(ConnectionState::Disconnected, None);
    }

    fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    fn notify_resources(&self, suffixes: &[&str]) {
        let base = format!("irc://agents/{}", self.id);
        for suffix in suffixes {
            let _ = self.resource_updates.send(format!("{base}/{suffix}"));
        }
    }

    /// Invalidate the event resources, and every watch that selects the record
    /// just appended.
    ///
    /// Testing the watch filters here rather than at the subscription is what
    /// keeps a watch quiet: a client watching one channel is woken by traffic
    /// in that channel, not by every line the connection happens to see.
    fn notify_journal_append(&self) {
        self.notify_resources(&["events"]);
        let Some(event) = self.journal.latest_event() else {
            return;
        };
        if event.mentions_me {
            self.notify_resources(&["inbox"]);
        }
        if event.verbosity == EventVerbosity::Wire || event.semantic.is_none() {
            self.notify_resources(&["wire"]);
        }
        if let Some(target) = event.target.as_deref() {
            let _ = self.resource_updates.send(ResourceUris::transcript(
                &self.id,
                &self.isupport.case_mapping().fold(target),
            ));
        }
        for uri in self
            .watches
            .matching_uris(&self.id, event, self.isupport.case_mapping())
        {
            let _ = self.resource_updates.send(uri);
        }
    }

    /// Invalidate only the channel resources whose contents actually changed.
    ///
    /// The expanded channel resources were previously invisible to
    /// subscribers: state changes notified the aggregate `state` resource and
    /// nothing else, so a client subscribed to one channel never heard about
    /// it. Diffing here also means a busy channel does not invalidate the
    /// quiet one beside it.
    fn notify_changed_channels(
        &self,
        before: &BTreeMap<String, ChannelState>,
        after: &BTreeMap<String, ChannelState>,
    ) {
        for (key, channel) in after {
            let previous = before.get(key);
            if previous == Some(channel) {
                continue;
            }
            let _ = self
                .resource_updates
                .send(ResourceUris::channel(&self.id, &channel.name));
            if previous.map(|previous| &previous.members) != Some(&channel.members) {
                let _ = self
                    .resource_updates
                    .send(ResourceUris::channel_members(&self.id, &channel.name));
            }
            if previous.map(|previous| &previous.topic) != Some(&channel.topic) {
                let _ = self
                    .resource_updates
                    .send(ResourceUris::channel_topic(&self.id, &channel.name));
            }
        }
        // A channel we left disappears from the map; subscribers to it still
        // need to hear that it is gone.
        for (key, channel) in before {
            if !after.contains_key(key) {
                let _ = self
                    .resource_updates
                    .send(ResourceUris::channel(&self.id, &channel.name));
            }
        }
    }
}

fn protocol_catalog() -> CompatibilityCatalog {
    let mut catalog = CompatibilityCatalog::with_static_registry();
    catalog.ctcp_commands = BTreeSet::from([
        "ACTION".into(),
        "CLIENTINFO".into(),
        "DCC".into(),
        "PING".into(),
        "TIME".into(),
        "VERSION".into(),
    ]);
    catalog.dcc_variants = BTreeSet::from([
        "CHAT".into(),
        "SEND".into(),
        "RESUME".into(),
        "ACCEPT".into(),
        "REVERSE".into(),
    ]);
    catalog
}

enum ConnectionExit {
    Shutdown,
    Lost(GatewayError),
}

enum DirectSetup {
    Accept(tokio::net::TcpListener),
    Connect(SocketAddr),
}

async fn dcc_source_metadata(source_path: &std::path::Path) -> Result<std::fs::Metadata> {
    let metadata = tokio::fs::metadata(source_path).await.map_err(|source| {
        GatewayError::io("inspect DCC source_path on the gateway host", source)
    })?;
    if !metadata.is_file() {
        return Err(GatewayError::Dcc(format!(
            "DCC source_path on the gateway host is not a regular file: {}",
            source_path.display()
        )));
    }
    Ok(metadata)
}

fn validate_peer(peer: &str) -> Result<()> {
    Nickname::new(peer)
        .map(|_| ())
        .map_err(|error| GatewayError::InvalidMessage(format!("invalid DCC peer: {error}")))
}

fn parse_endpoint(address: &str, port: u16, allow_private_addresses: bool) -> Result<SocketAddr> {
    if port == 0 {
        return Err(GatewayError::Dcc(
            "ordinary DCC endpoint uses port zero".into(),
        ));
    }
    let address = parse_address(address).map_err(|error| GatewayError::Dcc(error.to_string()))?;
    if address.is_unspecified()
        || address.is_multicast()
        || matches!(address, std::net::IpAddr::V4(address) if address.is_broadcast())
        || (!allow_private_addresses && is_private_or_local(address))
    {
        return Err(GatewayError::Dcc(format!(
            "DCC peer advertised unusable address {address}"
        )));
    }
    Ok(SocketAddr::new(address, port))
}

fn is_private_or_local(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(address) => {
            let octets = address.octets();
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        }
        std::net::IpAddr::V6(address) => {
            address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local()
        }
    }
}

fn dcc_manager_error(error: crate::dcc::manager::DccManagerError) -> GatewayError {
    match error {
        crate::dcc::manager::DccManagerError::Limit(limit) => {
            GatewayError::ResourceLimit(format!("active DCC session limit reached: {limit}"))
        }
        other => GatewayError::Dcc(other.to_string()),
    }
}

fn map_codec_error(error: CodecError) -> GatewayError {
    match error {
        CodecError::Io(source) => GatewayError::io("write IRC message", source),
        CodecError::Encode(source) => GatewayError::InvalidMessage(source.to_string()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReconnectDecision {
    Reconnect,
    Shutdown,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recovery_fixture() -> (AgentActor, IrcFramed, tokio::io::DuplexStream) {
        let updates = broadcast::channel(16).0;
        let limits = crate::mcp::watch::WatchLimits {
            max_per_owner: 1,
            time_to_live: Duration::from_secs(60),
        };
        let registration = RegistrationRequest {
            sasl: None,
            nickname: Nickname::new("Me").unwrap(),
            nickname_fallbacks: Vec::new(),
            nick_conflict_policy: NickConflictPolicy::default(),
            username: "me".into(),
            real_name: "Me".into(),
            channels: BTreeSet::from([ChannelName::new("#Room").unwrap()]),
        };
        let (_, mut actor, _) = AgentHandle::spawn(
            AgentId::new(),
            Arc::new(Config::default()),
            registration,
            updates.clone(),
            Arc::new(WatchRegistry::new(limits, updates)),
            Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .unwrap(),
            None,
        );
        actor
            .state
            .send_modify(|state| state.identity.nickname = Some("Me".into()));
        for line in [
            ":s CAP * LS :draft/chathistory batch message-tags server-time",
            ":s CAP * ACK :draft/chathistory batch message-tags server-time",
        ] {
            actor
                .capabilities
                .apply(&WireMessage::parse(line.to_owned().into()).unwrap());
        }
        let (client, server) = tokio::io::duplex(8192);
        let stream: BoxedIrcStream = Box::pin(client);
        (actor, Framed::new(stream, IrcCodec::traditional()), server)
    }

    async fn receive(actor: &mut AgentActor, framed: &mut IrcFramed, line: &str) {
        let wire = WireMessage::parse(line.to_owned().into()).unwrap();
        actor.handle_inbound(framed, wire).await.unwrap();
    }

    #[tokio::test]
    async fn multiline_without_echo_journals_one_synthetic_message_and_every_wire_frame() {
        use crate::irc::{
            correlation::CommandOutcome,
            multiline::{Batch, Limits},
            semantic::SemanticEvent,
        };

        let (mut actor, mut framed, _server) = recovery_fixture();
        for line in [
            ":s CAP * NEW :draft/multiline=max-bytes=128,max-lines=5",
            ":s CAP * ACK :draft/multiline",
        ] {
            actor
                .capabilities
                .apply(&WireMessage::parse(line.into()).unwrap());
        }
        actor.capabilities.publish_into(&mut actor.protocol);
        let text = "one\n\ntwo";
        let message = OutboundMessage::new("PRIVMSG", vec!["#Room".into()]).with_trailing(text);
        let batch = Batch::plan(text, 64, 5, Limits::negotiated(&actor.protocol).unwrap()).unwrap();
        assert!(actor.send_strategy(&message, true, Some(&batch)).is_err());
        let request = ExecuteRequest {
            message,
            completion_mode: CompletionMode::Send {
                require_echo: false,
                multiline: Some(batch),
            },
            timeout: Duration::from_secs(1),
        };
        let (tx, rx) = oneshot::channel();
        actor.execute(request, tx, &mut framed).await.unwrap();
        assert_eq!(
            rx.await.unwrap().unwrap().outcome,
            CommandOutcome::SentUnconfirmed
        );
        let events = actor.journal.read_latest(8, &RecentQuery::default());
        assert_eq!(events.len(), 5);
        assert!(events.iter().all(|event| event.wire.is_some()));
        assert!(events[..4].iter().all(|event| event.semantic.is_none()));
        assert_eq!(events[4].origin, EventOrigin::Synthetic);
        let Some(EventPayload::Irc(projection)) = &events[4].semantic else {
            panic!("missing message")
        };
        assert!(
            matches!(&projection.event, SemanticEvent::MessageChannel { text: body, .. } if body == text)
        );
    }

    #[tokio::test]
    async fn only_a_live_self_join_confirms_autojoin_and_a_denied_rejoin_is_forgotten() {
        use tokio::io::AsyncWriteExt;

        for source in [MotdSource::Initial, MotdSource::Reconnect] {
            let (mut actor, mut framed, mut server) = recovery_fixture();
            server
                .write_all(
                    b":s 353 Me = #Room :Me\r\n\
                :peer!u@host JOIN #room\r\n\
                :s BATCH +old chathistory #Room\r\n\
                @batch=old :Me!u@host JOIN #Room\r\n\
                :s BATCH -old\r\n\
                :s 473 Me #room :Invite only\r\n",
                )
                .await
                .unwrap();
            server.shutdown().await.unwrap();
            let result = actor.restore_channels(&mut framed, source).await;
            assert!(!actor.is_joined("#ROOM"));
            if source == MotdSource::Initial {
                assert!(matches!(result, Err(GatewayError::Registration { .. })));
            } else {
                result.unwrap();
                assert!(actor.registration.channels.is_empty());
                assert!(actor.recovery.is_empty());
                assert!(
                    actor
                        .state
                        .borrow()
                        .last_error
                        .as_deref()
                        .unwrap()
                        .contains("473")
                );
            }
        }
    }

    #[tokio::test]
    async fn all_joins_precede_resync_and_implicit_snapshots_need_only_mode() {
        use tokio::io::AsyncWriteExt;

        let (mut actor, mut framed, mut server) = recovery_fixture();
        actor.registration.channels = (0..50)
            .map(|n| ChannelName::new(format!("#room{n:02}")).unwrap())
            .collect();
        for channel in &actor.registration.channels {
            let response = format!(":Me JOIN {channel}\r\n:s 366 Me {channel} :End of NAMES\r\n");
            server.write_all(response.as_bytes()).await.unwrap();
        }
        server.shutdown().await.unwrap();
        actor
            .restore_channels(&mut framed, MotdSource::Initial)
            .await
            .unwrap();
        let commands: Vec<_> = actor
            .journal
            .read_latest(512, &RecentQuery::default())
            .into_iter()
            .filter(|event| event.direction == EventDirection::Outbound)
            .map(|event| event.wire.unwrap().command)
            .collect();
        assert!(commands[..50].iter().all(|command| command == "JOIN"));
        assert!(commands[50..99].iter().all(|command| command == "MODE"));
        // The last JOIN is confirmed but its implicit NAMES hasn't arrived yet.
        assert_eq!(&commands[99..], ["NAMES", "TOPIC", "MODE"]);
    }

    #[tokio::test]
    async fn revoked_during_another_rejoin_never_reenters_the_restore_list() {
        use tokio::io::AsyncWriteExt;

        let (mut actor, mut framed, mut server) = recovery_fixture();
        actor
            .registration
            .channels
            .insert(ChannelName::new("#Z").unwrap());
        server
            .write_all(b":Me JOIN #z\r\n:op KICK #Z Me :removed\r\n:Me JOIN #Room\r\n")
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        actor
            .restore_channels(&mut framed, MotdSource::Reconnect)
            .await
            .unwrap();
        assert_eq!(actor.recovery.len(), 1);
        assert_eq!(actor.recovery[0].channel, "#Room");
        assert!(!actor.is_joined("#z"));
    }

    #[tokio::test]
    async fn interrupted_flush_fails_the_connection_and_never_promises_a_safe_retry() {
        let (mut actor, _, _) = recovery_fixture();
        let (client, _blocked_peer) = tokio::io::duplex(1);
        let stream: BoxedIrcStream = Box::pin(client);
        let mut framed = Framed::new(stream, IrcCodec::traditional());
        let (completion, result) = oneshot::channel();
        let request = ExecuteRequest {
            message: OutboundMessage::new("PRIVMSG", vec!["#Room".into()]).with_trailing("hello"),
            completion_mode: CompletionMode::FireAndForget,
            timeout: Duration::from_millis(10),
        };
        let write = actor.execute(request, completion, &mut framed);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), write)
                .await
                .unwrap(),
            Err(GatewayError::Indeterminate(_))
        ));
        let result = result.await.unwrap().unwrap();
        assert_eq!(
            result.outcome,
            crate::irc::correlation::CommandOutcome::Indeterminate
        );
        assert!(!result.retriable);
        assert!(actor.pending_commands.is_empty());
    }

    #[tokio::test]
    async fn another_live_nickname_on_our_sasl_account_is_not_an_echo() {
        let (mut actor, mut framed, _) = recovery_fixture();
        actor
            .state
            .send_modify(|s| s.identity.account = Some("shared".into()));
        receive(
            &mut actor,
            &mut framed,
            "@account=shared :Else!u@host PRIVMSG Me :hi",
        )
        .await;
        assert!(!actor.journal.latest_event().unwrap().authored_by_me);
        receive(
            &mut actor,
            &mut framed,
            "@account=shared :me!u@host PRIVMSG Else :hello",
        )
        .await;
        assert!(actor.journal.latest_event().unwrap().authored_by_me);
    }

    #[tokio::test]
    async fn recovery_does_not_hide_another_connection_sharing_the_account_or_nickname() {
        use tokio::io::AsyncWriteExt;
        let (mut actor, mut framed, mut server) = recovery_fixture();
        actor
            .state
            .send_modify(|s| s.identity.account = Some("shared".into()));
        server.write_all(b":me JOIN #Room\r\n").await.unwrap();
        actor
            .restore_channels(&mut framed, MotdSource::Reconnect)
            .await
            .unwrap();
        actor.recover_history(&mut framed).await.unwrap();
        receive(&mut actor, &mut framed, ":s BATCH +p chathistory #Room").await;
        for (nick, account, own) in [
            ("Else", "shared", false),
            ("Me", "other", false),
            ("Me", "shared", true),
        ] {
            let line = format!("@batch=p;account={account} :{nick}!u@h PRIVMSG #Room :hello");
            receive(&mut actor, &mut framed, &line).await;
            assert_eq!(actor.journal.latest_event().unwrap().authored_by_me, own);
        }
        let watch = WatchFilter {
            targets: BTreeSet::from(["#Room".into()]),
            ..WatchFilter::default()
        };
        assert_eq!(actor.tally_activity(None, &[watch], 0).total, 2);
    }

    #[tokio::test]
    async fn taking_another_speakers_nickname_does_not_consume_their_message() {
        let (mut actor, mut framed, _) = recovery_fixture();
        receive(&mut actor, &mut framed, ":Else!u@host PRIVMSG #Room :hello").await;
        receive(&mut actor, &mut framed, ":me!u@host NICK :Else").await;
        let watch = WatchFilter {
            targets: BTreeSet::from(["#Room".into()]),
            ..WatchFilter::default()
        };
        assert_eq!(
            actor.state.borrow().identity.nickname.as_deref(),
            Some("Else")
        );
        assert_eq!(actor.tally_activity(None, &[watch], 0).total, 1);
    }

    #[tokio::test]
    async fn pending_writes_do_not_cross_departure_or_connection_loss() {
        let (mut actor, mut framed, _server) = recovery_fixture();
        for departure in [":op KICK #room :ME", ":Me PART :#Room", "disconnect"] {
            receive(&mut actor, &mut framed, ":me!u@h JOIN :#ROOM").await;
            assert!(actor.is_joined("#room"));
            let (completion, result) = oneshot::channel();
            actor.deferred_commands.push_back((
                ExecuteRequest {
                    message: OutboundMessage::new("PRIVMSG", vec!["#room".into()])
                        .with_trailing("old"),
                    completion_mode: CompletionMode::Auto,
                    timeout: Duration::from_secs(1),
                },
                completion,
            ));
            if departure == "disconnect" {
                actor.fail_pending_commands("lost".into());
                actor.set_connection_state(ConnectionState::Reconnecting, None);
            } else {
                receive(&mut actor, &mut framed, departure).await;
                assert!(actor.registration.channels.is_empty());
            }
            assert!(actor.deferred_commands.is_empty());
            assert!(result.await.unwrap().is_err());
            assert!(!actor.is_joined("#room"));
        }
    }

    #[tokio::test]
    async fn recovery_advances_across_full_pages_and_ignores_context_and_live_overlap() {
        use tokio::io::AsyncWriteExt;

        let (mut actor, mut framed, mut server) = recovery_fixture();
        for line in [
            ":Me JOIN #Room",
            "@msgid=m0 :a PRIVMSG #Room :checkpoint",
            "@msgid=typing;+typing=active :a TAGMSG #Room",
        ] {
            receive(&mut actor, &mut framed, line).await;
        }
        actor.set_connection_state(ConnectionState::Reconnecting, None);
        server.write_all(b":me JOIN #room * :Me\r\n").await.unwrap();
        actor
            .restore_channels(&mut framed, MotdSource::Reconnect)
            .await
            .unwrap();
        actor.recover_history(&mut framed).await.unwrap();
        assert_eq!(
            actor
                .journal
                .latest_event()
                .unwrap()
                .wire
                .as_ref()
                .unwrap()
                .params[2],
            "msgid=m0"
        );
        receive(&mut actor, &mut framed, ":s BATCH +p chathistory #room").await;
        receive(
            &mut actor,
            &mut framed,
            "@msgid=m101 :a PRIVMSG #Room :live",
        )
        .await;
        for index in 1..=100 {
            let line = format!("@batch=p;msgid=m{index} :a PRIVMSG #Room :{index}");
            receive(&mut actor, &mut framed, &line).await;
        }
        for line in [
            "@batch=p;msgid=preview;draft/chathistory-context :a NOTICE #Room :related",
            "@batch=p :op KICK #Room Me :past",
            ":s BATCH -p",
        ] {
            receive(&mut actor, &mut framed, line).await;
        }
        assert!(actor.is_joined("#Room"));
        actor.recover_history(&mut framed).await.unwrap();
        assert_eq!(
            actor
                .journal
                .latest_event()
                .unwrap()
                .wire
                .as_ref()
                .unwrap()
                .params[2],
            "msgid=m100"
        );
        for line in [
            "@draft/chathistory-end :s BATCH +q chathistory #Room",
            "@batch=q;msgid=m101 :a PRIVMSG #Room :replayed",
            ":s BATCH -q",
        ] {
            receive(&mut actor, &mut framed, line).await;
        }
        let events = actor.journal.read_latest(256, &RecentQuery::default());
        assert_eq!(
            events
                .iter()
                .filter(|event| event.class == EventClass::MessageChannel)
                .count(),
            102
        );
        assert_eq!(
            actor.history_markers["#room"].reference.to_wire(),
            "msgid=m101"
        );
        assert!(actor.state.borrow().history_gaps.is_empty());
        assert!(actor.recovery.is_empty());
    }

    #[tokio::test]
    async fn only_the_current_page_label_and_target_can_advance_recovery() {
        use tokio::io::AsyncWriteExt;

        let (mut actor, mut framed, mut server) = recovery_fixture();
        for line in [
            ":s CAP * NEW :labeled-response",
            ":s CAP * ACK :labeled-response",
        ] {
            actor
                .capabilities
                .apply(&WireMessage::parse(line.into()).unwrap());
        }
        actor.isupport.apply_tokens(["CHATHISTORY=1"]);
        receive(&mut actor, &mut framed, ":Me JOIN #Room").await;
        receive(
            &mut actor,
            &mut framed,
            "@msgid=start :a PRIVMSG #Room :old",
        )
        .await;
        actor.set_connection_state(ConnectionState::Reconnecting, None);
        server.write_all(b":me JOIN #Room\r\n").await.unwrap();
        actor
            .restore_channels(&mut framed, MotdSource::Reconnect)
            .await
            .unwrap();
        actor.recover_history(&mut framed).await.unwrap();
        let label = actor
            .journal
            .latest_event()
            .unwrap()
            .correlation
            .label
            .clone()
            .unwrap();
        for line in [
            "@label=expired :s FAIL CHATHISTORY INVALID_TARGET AFTER #room :old".to_owned(),
            format!("@label={label} :s FAIL CHATHISTORY INVALID_TARGET AFTER #else :other"),
            "@label=foreign :s BATCH +x chathistory #room".into(),
            "@batch=x;msgid=foreign :a PRIVMSG #room :past".into(),
            ":s BATCH -x".into(),
            format!("@label={label} :s BATCH +y chathistory #else"),
            ":s BATCH -y".into(),
            format!("@label={label} :s BATCH +z history #room"),
            ":s BATCH -z".into(),
        ] {
            receive(&mut actor, &mut framed, &line).await;
        }
        assert!(!actor.seen_message_ids.contains("foreign"));
        assert!(actor.recovery[0].page.as_ref().unwrap().batch.is_none());
        for line in [
            format!("@label={label} :s BATCH +outer labeled-response"),
            "@batch=outer :s BATCH +h chathistory #ROOM".into(),
            "@batch=h;msgid=next :a PRIVMSG #Room :new".into(),
            "@batch=outer :s BATCH -h".into(),
            ":s BATCH -outer".into(),
        ] {
            receive(&mut actor, &mut framed, &line).await;
        }
        assert_eq!(
            actor.history_markers["#room"].reference.to_wire(),
            "msgid=next"
        );
        actor.recover_history(&mut framed).await.unwrap();
        let fresh = actor
            .journal
            .latest_event()
            .unwrap()
            .correlation
            .label
            .clone()
            .unwrap();
        assert_ne!(fresh, label);
        for line in [
            format!("@label={label} :s FAIL CHATHISTORY INVALID_PARAMS AFTER :late"),
            format!("@label={fresh};draft/chathistory-end :s BATCH +end chathistory #Room"),
            ":s BATCH -end".into(),
        ] {
            receive(&mut actor, &mut framed, &line).await;
        }
        assert!(actor.recovery.is_empty());
        assert!(actor.state.borrow().history_gaps.is_empty());
    }

    #[tokio::test]
    async fn unlabeled_recovery_rejects_only_its_own_channel_failure() {
        use tokio::io::AsyncWriteExt;

        let (mut actor, mut framed, mut server) = recovery_fixture();
        server.write_all(b":me JOIN #Room\r\n").await.unwrap();
        actor
            .restore_channels(&mut framed, MotdSource::Reconnect)
            .await
            .unwrap();
        actor.recover_history(&mut framed).await.unwrap();
        receive(
            &mut actor,
            &mut framed,
            ":s FAIL CHATHISTORY INVALID_TARGET LATEST #other :error",
        )
        .await;
        assert_eq!(actor.recovery.len(), 1);
        receive(
            &mut actor,
            &mut framed,
            ":s FAIL CHATHISTORY INVALID_TARGET LATEST #room :error",
        )
        .await;
        assert!(actor.recovery.is_empty());
        assert!(actor.state.borrow().history_gaps.contains_key("#room"));
    }

    #[tokio::test]
    async fn rejected_playback_releases_the_collector_before_disconnect() {
        let (mut actor, mut framed, _peer) = recovery_fixture();
        actor.correlator = Correlator::new(CorrelatorLimits {
            max_active_batches: 1,
            ..CorrelatorLimits::default()
        });
        for line in [
            ":s CAP * NEW :labeled-response soju.im/search",
            ":s CAP * ACK :labeled-response soju.im/search",
        ] {
            actor
                .capabilities
                .apply(&WireMessage::parse(line.into()).unwrap());
        }
        let request = ExecuteRequest {
            message: OutboundMessage::new("SEARCH", vec!["in=#Room;text=test".into()]),
            completion_mode: CompletionMode::Auto,
            timeout: Duration::from_secs(1),
        };
        let (tx, rx) = oneshot::channel();
        actor.execute(request, tx, &mut framed).await.unwrap();
        let label = actor.command_labels.keys().next().unwrap().clone();
        receive(
            &mut actor,
            &mut framed,
            &format!("@label={label} :s BATCH +p soju.im/search"),
        )
        .await;
        receive(
            &mut actor,
            &mut framed,
            "@batch=p :a BATCH +m draft/multiline #Room",
        )
        .await;
        assert!(matches!(
            rx.await.unwrap(),
            Err(GatewayError::ResourceLimit(_))
        ));
        assert_eq!(actor.correlator.pending_count(), 0);
        assert!(actor.command_labels.is_empty());
        assert!(actor.command_first_events.is_empty());
        actor.reset_connection_protocol();
    }

    #[tokio::test]
    async fn recovery_cannot_skip_a_rejected_batch_or_unpublished_message() {
        use tokio::io::AsyncWriteExt;

        for overflow in [true, false] {
            let (mut actor, mut framed, mut server) = recovery_fixture();
            receive(&mut actor, &mut framed, ":Me JOIN #Room").await;
            receive(&mut actor, &mut framed, "@msgid=old :a PRIVMSG #Room :old").await;
            actor.set_connection_state(ConnectionState::Reconnecting, None);
            server.write_all(b":me JOIN #Room\r\n").await.unwrap();
            actor
                .restore_channels(&mut framed, MotdSource::Reconnect)
                .await
                .unwrap();
            actor.recover_history(&mut framed).await.unwrap();
            actor.correlator = Correlator::new(CorrelatorLimits {
                max_active_batches: if overflow { 1 } else { 2 },
                ..CorrelatorLimits::default()
            });
            for line in [
                ":s BATCH +p chathistory #Room",
                "@batch=p;msgid=new :a BATCH +m draft/multiline #Room",
                "@batch=m :a PRIVMSG #Room :new",
            ] {
                receive(&mut actor, &mut framed, line).await;
            }
            if !overflow {
                actor.journal = crate::agent::journal::EventJournal::new(1, 1);
            }
            receive(&mut actor, &mut framed, "@batch=p :a BATCH -m").await;
            receive(&mut actor, &mut framed, ":s BATCH -p").await;
            assert!(actor.state.borrow().history_gaps.contains_key("#room"));
            assert!(!actor.seen_message_ids.contains("new"));
            assert_eq!(
                actor.history_markers["#room"].reference.to_wire(),
                "msgid=old"
            );
        }
    }

    #[tokio::test]
    async fn expired_anchor_checks_the_tail_and_reports_a_gap() {
        use tokio::io::AsyncWriteExt;

        let (mut actor, mut framed, mut server) = recovery_fixture();
        receive(&mut actor, &mut framed, ":Me JOIN #Room").await;
        receive(
            &mut actor,
            &mut framed,
            "@msgid=expired :a PRIVMSG #Room :old",
        )
        .await;
        actor.set_connection_state(ConnectionState::Reconnecting, None);
        server.write_all(b":me JOIN #Room\r\n").await.unwrap();
        actor
            .restore_channels(&mut framed, MotdSource::Reconnect)
            .await
            .unwrap();
        for payload in [None, Some("@batch=b;msgid=new :a PRIVMSG #room :tail")] {
            actor.recover_history(&mut framed).await.unwrap();
            receive(&mut actor, &mut framed, ":s BATCH +b chathistory #room").await;
            if let Some(line) = payload {
                receive(&mut actor, &mut framed, line).await;
            }
            receive(&mut actor, &mut framed, ":s BATCH -b").await;
        }
        assert!(actor.recovery.is_empty());
        assert!(actor.state.borrow().history_gaps.contains_key("#room"));
        assert_eq!(
            actor.history_markers["#room"].reference.to_wire(),
            "msgid=new"
        );
    }

    #[tokio::test]
    async fn repeated_or_unfinished_pages_stop_without_moving_the_checkpoint() {
        use tokio::io::AsyncWriteExt;

        for timeout in [false, true] {
            let (mut actor, mut framed, mut server) = recovery_fixture();
            actor.isupport.apply_tokens(["CHATHISTORY=1"]);
            receive(&mut actor, &mut framed, ":Me JOIN #Room").await;
            receive(&mut actor, &mut framed, "@msgid=m :a PRIVMSG #Room :old").await;
            actor.set_connection_state(ConnectionState::Reconnecting, None);
            server.write_all(b":me JOIN #Room\r\n").await.unwrap();
            actor
                .restore_channels(&mut framed, MotdSource::Reconnect)
                .await
                .unwrap();
            actor.recover_history(&mut framed).await.unwrap();
            receive(&mut actor, &mut framed, ":s BATCH +p chathistory #Room").await;
            if timeout {
                receive(
                    &mut actor,
                    &mut framed,
                    "@batch=p;msgid=n :a PRIVMSG #Room :new",
                )
                .await;
                actor.recovery[0].page.as_mut().unwrap().sent =
                    Instant::now() - Duration::from_secs(6);
                actor.recover_history(&mut framed).await.unwrap();
            } else {
                receive(
                    &mut actor,
                    &mut framed,
                    "@batch=p;msgid=m :a PRIVMSG #Room :old",
                )
                .await;
                receive(&mut actor, &mut framed, ":s BATCH -p").await;
            }
            assert!(actor.recovery.is_empty());
            assert!(actor.state.borrow().history_gaps.contains_key("#room"));
            assert_eq!(
                actor.history_markers["#room"].reference.to_wire(),
                "msgid=m"
            );
        }
    }

    #[test]
    fn protocol_catalog_keeps_ctcp_separate_from_capabilities() {
        let catalog = protocol_catalog();
        assert!(catalog.ctcp_commands.contains("DCC"));
        assert!(catalog.capabilities.is_empty());
    }

    #[test]
    fn line_budget_projection_is_typed() {
        let projected = ActiveLineBudget::from(LineBudget::TRADITIONAL);
        assert_eq!(projected.max_body_bytes, 512);
        assert_eq!(projected.max_tag_bytes, 4096);
    }

    #[test]
    fn a_reconnect_delay_too_large_to_schedule_clamps_instead_of_panicking() {
        let now = Timestamp::now();
        assert_eq!(scheduled_attempt_at(now, Duration::ZERO), None);
        assert!(
            scheduled_attempt_at(now, Duration::from_millis(200))
                .expect("a pending attempt is scheduled")
                > now
        );
        // `reconnect.max_delay_ms` is an operator-supplied u64, so the whole
        // range has to answer with a timestamp rather than an abort.
        for absurd in [Duration::from_millis(u64::MAX), Duration::MAX] {
            assert_eq!(
                scheduled_attempt_at(now, absurd),
                Some(Timestamp::MAX),
                "a delay past the end of the calendar clamps"
            );
        }
    }

    #[test]
    fn only_known_batch_types_are_history() {
        assert!(is_history_batch_kind("chathistory"));
        assert!(is_history_batch_kind("draft/chathistory"));
        assert!(is_history_batch_kind("HISTORY"));
        assert!(!is_history_batch_kind("draft/no-history"));
    }

    #[tokio::test]
    async fn dcc_send_source_errors_name_the_gateway_host() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("missing.bin");
        let error = dcc_source_metadata(&missing)
            .await
            .expect_err("missing source must fail");

        assert!(
            error
                .to_string()
                .contains("source_path on the gateway host")
        );
    }

    #[test]
    fn private_dcc_endpoints_require_an_explicit_opt_in() {
        assert!(parse_endpoint("127.0.0.1", 5000, false).is_err());
        assert!(parse_endpoint("10.0.0.2", 5000, false).is_err());
        assert!(parse_endpoint("10.0.0.2", 5000, true).is_ok());
        assert!(parse_endpoint("203.0.113.2", 5000, false).is_ok());
    }
}
