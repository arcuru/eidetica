//! Web dashboard backed by ordinary Unix Service clients.

mod accounts;

use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension, Form, Json, Router,
    extract::{Query, RawQuery, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use eidetica::{
    Database, Error, ID, Instance, Snapshot,
    account::{AccountSession, IdentityStatus, SyncSettings, TrackedDatabase},
    auth::{AuthError, AuthKey, Permission, crypto::PublicKey},
    service::RemoteConnection,
    sync::{BootstrapRequest, DatabaseTicket, SyncError},
};
use serde::Deserialize;
use tokio::{
    sync::{OwnedSemaphorePermit, RwLock, Semaphore},
    time::{Instant, timeout},
};
use tower_cookies::{Cookie, CookieManagerLayer, Cookies, cookie::SameSite};
use uuid::Uuid;

use crate::{
    forms::{
        self, AccessDecisionForm, DatabaseQuery, LoginForm, SyncPreferencesForm, TrackDatabaseForm,
    },
    templates::{self, DatabaseInfo},
};

const COOKIE: &str = "eidetica_dashboard_session";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const MAX_SESSIONS: usize = 32;
const LOGIN_TIMEOUT: Duration = Duration::from_secs(45);
const INTENT_TTL: Duration = Duration::from_secs(300);
const MAX_INTENTS: usize = 1024;

/// Run the local dashboard as an Eidetica Service client.
#[derive(clap::Parser, Debug)]
#[command(about)]
pub struct Args {
    /// Absolute path to the trusted Unix socket used by `eidetica daemon`.
    #[arg(long)]
    socket: PathBuf,
    /// Local HTTP bind address (loopback only).
    #[arg(long, default_value = "127.0.0.1")]
    host: IpAddr,
    #[arg(long, default_value_t = 5942)]
    port: u16,
}

pub async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    if !args.host.is_loopback() {
        return Err("the standalone dashboard listens on loopback only".into());
    }
    let path = args.socket.to_str().ok_or("socket path must be UTF-8")?;
    let url = format!("unix://{path}");
    timeout(CONNECT_TIMEOUT, Instance::connect(&url)).await??;
    let listener = tokio::net::TcpListener::bind((args.host, args.port)).await?;
    let addr = listener.local_addr()?;
    println!("Dashboard listening on http://{addr}");
    let state = Web::new(url, addr, IDLE_TIMEOUT);
    let sweeper = state.sweep();
    let result = axum::serve(listener, router(state)).await;
    sweeper.abort();
    result?;
    Ok(())
}

#[derive(Clone)]
struct Web {
    url: Arc<str>,
    address: SocketAddr,
    browsers: Arc<Mutex<Browsers>>,
    slots: Arc<Semaphore>,
    idle: Duration,
}

#[derive(Default)]
struct Browsers {
    intents: HashMap<String, Intent>,
    sessions: HashMap<String, Active>,
}

struct Intent {
    generation: String,
    expires: Instant,
    started: bool,
}

struct Active {
    session: Arc<Session>,
    last_seen: Instant,
}

struct Session {
    instance: Instance,
    connections: [RemoteConnection; 2],
    user: RwLock<AccountSession>,
    // A peer wait occupies both its AccountSession and the daemon's serial
    // request loop. Keep one separate authenticated lane for ticket joins.
    join_user: tokio::sync::Mutex<AccountSession>,
    generation: String,
    // In-flight handlers still count against the bound until their keys drop.
    _slot: OwnedSemaphorePermit,
}

impl Session {
    fn is_closed(&self) -> bool {
        self.connections.iter().any(RemoteConnection::is_closed)
    }

    fn retire(&self) {
        for connection in &self.connections {
            connection.retire();
        }
    }
}

impl Browsers {
    fn prune(&mut self, now: Instant, idle: Duration) {
        self.intents.retain(|_, intent| intent.expires > now);
        self.sessions.retain(|_, active| {
            let live = now - active.last_seen < idle && !active.session.is_closed();
            if !live {
                active.session.retire();
            }
            live
        });
    }
}

impl Web {
    fn new(url: String, address: SocketAddr, idle: Duration) -> Self {
        Self {
            url: url.into(),
            address,
            browsers: Default::default(),
            slots: Arc::new(Semaphore::new(MAX_SESSIONS)),
            idle,
        }
    }

    fn sweep(&self) -> tokio::task::JoinHandle<()> {
        let browsers = Arc::downgrade(&self.browsers);
        let idle = self.idle;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(SWEEP_INTERVAL.min(idle));
            loop {
                tick.tick().await;
                let Some(browsers) = browsers.upgrade() else {
                    break;
                };
                browsers.lock().unwrap().prune(Instant::now(), idle);
            }
        })
    }

    fn session(&self, cookies: &Cookies, touch: bool) -> Option<Arc<Session>> {
        let token = cookies.get(COOKIE)?;
        let mut browsers = self.browsers.lock().unwrap();
        let now = Instant::now();
        browsers.prune(now, self.idle);
        let active = browsers.sessions.get_mut(token.value())?;
        if touch {
            active.last_seen = now;
        }
        Some(active.session.clone())
    }
}

fn router(state: Web) -> Router {
    let protected = Router::new()
        .route("/dashboard", get(dashboard))
        .route("/dashboard/accounts", get(browse))
        .route("/dashboard/database", get(database))
        .route("/dashboard/database/sync", post(preferences))
        .route("/dashboard/track", post(track))
        .route("/dashboard/requests", get(requests))
        .route("/dashboard/requests/decide", post(decide))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));
    Router::new()
        .merge(protected)
        .route("/", get(root))
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
        .route("/register", get(register).post(handle_register_submit))
        .route("/health", get(health))
        .route("/stats", get(stats))
        .layer(middleware::from_fn_with_state(state.clone(), local_host))
        .layer(CookieManagerLayer::new())
        .with_state(state)
}

// All browser form writes (including login) require an Origin matching the
// request's own Host.
fn form_origin(headers: &HeaderMap) -> Result<(), StatusCode> {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .ok_or(StatusCode::FORBIDDEN)?;
    let origin = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|h| h.to_str().ok())
        .ok_or(StatusCode::FORBIDDEN)?;
    let parsed = url::Url::parse(origin).map_err(|_| StatusCode::FORBIDDEN)?;
    let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
    let host = if host.contains(':') && !host.ends_with(']') {
        host.to_string()
    } else {
        format!("{host}:{default_port}")
    };
    if matches!(parsed.scheme(), "http" | "https")
        && parsed.path() == "/"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed
            .host_str()
            .is_some_and(|h| format!("{h}:{}", parsed.port_or_known_default().unwrap_or(0)) == host)
    {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

/// Handler for POST /register - Registration is disabled
async fn handle_register_submit(headers: HeaderMap) -> Response {
    if let Err(code) = form_origin(&headers) {
        return code.into_response();
    }
    Html(templates::register_page()).into_response()
}

async fn local_host(State(state): State<Web>, request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if !matches!(host, Some(host) if host == state.address.to_string() || host == format!("localhost:{}", state.address.port()))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    // `no-referrer` makes browsers send Origin: null on form navigation.
    // Keep the origin for local POSTs without sending referrers off-site.
    response
        .headers_mut()
        .insert(header::REFERRER_POLICY, "same-origin".parse().unwrap());
    response
}

async fn require_session(
    State(state): State<Web>,
    cookies: Cookies,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(session) = state.session(&cookies, true) else {
        return Redirect::to("/login").into_response();
    };
    let write = request.method() == Method::POST;
    request.extensions_mut().insert(session.clone());
    let response = timeout(REQUEST_TIMEOUT, next.run(request)).await;
    // Do not return protected content from a request that finished after its
    // generation was removed. In particular, never set a new cookie here.
    if response.is_err() {
        session.retire();
    }
    let live = state
        .session(&cookies, false)
        .is_some_and(|current| Arc::ptr_eq(&current, &session));
    if live && let Ok(response) = response {
        response
    } else if write {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Html(templates::access_result_page(
                "Request interrupted; outcome unconfirmed",
                "Sign in again and check the current state before repeating the action.",
                None,
            )),
        )
            .into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

async fn root(State(state): State<Web>, cookies: Cookies) -> Redirect {
    if state.session(&cookies, true).is_some() {
        Redirect::to("/dashboard")
    } else {
        Redirect::to("/login")
    }
}

fn random() -> String {
    Uuid::new_v4().to_string()
}

fn set_cookie(cookies: &Cookies, token: String, headers: &HeaderMap) {
    let mut cookie = Cookie::new(COOKIE, token);
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Strict);
    cookie.set_path("/");
    cookie.set_secure(
        headers
            .get(header::ORIGIN)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|o| o.starts_with("https://")),
    );
    cookies.add(cookie);
}

fn render_login(
    state: &Web,
    cookies: &Cookies,
    headers: &HeaderMap,
    error: Option<&str>,
) -> Response {
    let mut browsers = state.browsers.lock().unwrap();
    let now = Instant::now();
    browsers.prune(now, state.idle);
    if let Some(cookie) = cookies.get(COOKIE) {
        if let Some(active) = browsers.sessions.get_mut(cookie.value()) {
            active.last_seen = now;
            return Redirect::to("/dashboard").into_response();
        }
        if let Some(intent) = browsers.intents.get(cookie.value()) {
            if intent.started {
                return (
                    StatusCode::CONFLICT,
                    "Sign-in is already in progress in this browser.",
                )
                    .into_response();
            }
            return Html(templates::login_form(error, Some(&intent.generation))).into_response();
        }
    }
    if browsers.intents.len() >= MAX_INTENTS {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let cookie = random();
    let generation = random();
    browsers.intents.insert(
        cookie.clone(),
        Intent {
            generation: generation.clone(),
            expires: now + INTENT_TTL,
            started: false,
        },
    );
    set_cookie(cookies, cookie, headers);
    Html(templates::login_form(error, Some(&generation))).into_response()
}

async fn login_page(State(state): State<Web>, cookies: Cookies, headers: HeaderMap) -> Response {
    render_login(&state, &cookies, &headers, None)
}

async fn login(
    State(state): State<Web>,
    cookies: Cookies,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let password = zeroize::Zeroizing::new(form.password);
    if let Err(status) = form_origin(&headers) {
        return status.into_response();
    }
    let Some(cookie) = cookies.get(COOKIE).map(|c| c.value().to_owned()) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let slot = {
        let mut browsers = state.browsers.lock().unwrap();
        browsers.prune(Instant::now(), state.idle);
        let Some(intent) = browsers
            .intents
            .get_mut(&cookie)
            .filter(|i| !i.started && form.generation.as_deref() == Some(&i.generation))
        else {
            return StatusCode::FORBIDDEN.into_response();
        };
        let Ok(slot) = state.slots.clone().try_acquire_owned() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Too many dashboard sessions; sign out or wait for an idle session to expire.",
            )
                .into_response();
        };
        intent.started = true;
        slot
    };
    let authenticate = || async {
        let instance = Instance::connect(&*state.url).await?;
        let connection = instance
            .remote_connection()
            .expect("Unix Service connection");
        let user = instance.login_account(&form.username, &password).await?;
        Ok::<_, Error>((instance, connection, user))
    };
    let result = timeout(LOGIN_TIMEOUT, async {
        let (instance, connection, user) = authenticate().await?;
        let (_, join_connection, join_user) = authenticate().await?;
        // Never pair two different logins if the name changed hands.
        if user.login_id() != join_user.login_id()
            || user.account().id() != join_user.account().id()
            || user.get_default_key()? != join_user.get_default_key()?
        {
            return Err(eidetica::account::AccountError::InvalidLocalState.into());
        }
        Ok::<_, Error>(Session {
            instance,
            connections: [connection, join_connection],
            user: RwLock::new(user),
            join_user: tokio::sync::Mutex::new(join_user),
            generation: random(),
            _slot: slot,
        })
    })
    .await;
    drop(password);
    let mut browsers = state.browsers.lock().unwrap();
    if browsers
        .intents
        .remove(&cookie)
        .is_none_or(|intent| intent.expires <= Instant::now())
    {
        return (StatusCode::CONFLICT, "Sign-in expired; load /login again.").into_response();
    }
    match result {
        Ok(Ok(session)) if !session.is_closed() => {
            let token = random();
            let session = Arc::new(session);
            browsers.sessions.insert(
                token.clone(),
                Active {
                    session,
                    last_seen: Instant::now(),
                },
            );
            set_cookie(&cookies, token, &headers);
            Redirect::to("/dashboard").into_response()
        }
        _ => {
            drop(browsers);
            render_login(
                &state,
                &cookies,
                &headers,
                Some("Sign-in failed. Check your credentials and the dashboard daemon."),
            )
        }
    }
}

fn protect_form(
    headers: &HeaderMap,
    session: &Session,
    generation: Option<&str>,
) -> Result<(), StatusCode> {
    form_origin(headers)?;
    if generation != Some(&session.generation) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

#[derive(Deserialize)]
struct Logout {
    generation: String,
}

async fn logout(
    State(state): State<Web>,
    cookies: Cookies,
    headers: HeaderMap,
    Form(input): Form<Logout>,
) -> Response {
    if let Err(status) = form_origin(&headers) {
        return status.into_response();
    }
    let Some(cookie) = cookies.get(COOKIE) else {
        return Redirect::to("/login").into_response();
    };
    let mut browsers = state.browsers.lock().unwrap();
    if let Some(session) = browsers.sessions.get(cookie.value()) {
        if input.generation != session.session.generation {
            return StatusCode::FORBIDDEN.into_response();
        }
        let session = browsers.sessions.remove(cookie.value()).unwrap();
        session.session.retire();
    } else if let Some(intent) = browsers.intents.get(cookie.value()) {
        if input.generation != intent.generation {
            return StatusCode::FORBIDDEN.into_response();
        }
        browsers.intents.remove(cookie.value());
    }
    let mut removal = Cookie::from(COOKIE);
    removal.set_path("/");
    cookies.remove(removal);
    Redirect::to("/login").into_response()
}

async fn register(State(state): State<Web>, cookies: Cookies) -> Response {
    if state.session(&cookies, true).is_some() {
        return Redirect::to("/dashboard").into_response();
    }
    Html(templates::register_page()).into_response()
}

async fn health(State(state): State<Web>) -> impl IntoResponse {
    let reachable = timeout(CONNECT_TIMEOUT, Instance::connect(&*state.url))
        .await
        .is_ok_and(|probe| probe.is_ok());
    (
        if reachable {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(serde_json::json!({
            "status": if reachable { "healthy" } else { "disconnected" },
            "backend": "daemon",
        })),
    )
}

async fn stats(State(state): State<Web>) -> Html<String> {
    let mut browsers = state.browsers.lock().unwrap();
    browsers.prune(Instant::now(), state.idle);
    templates::stats_page(browsers.sessions.len())
}

async fn database_info(
    tracked: &TrackedDatabase,
    db: eidetica::Result<Database>,
) -> (DatabaseInfo, Result<Snapshot, String>) {
    let (name, snapshot) = match db {
        Ok(db) => (
            templates::database_name(&db).await,
            db.snapshot().await.map_err(|e| e.to_string()),
        ),
        Err(_) => (
            Err("Target unavailable".into()),
            Err("Target unavailable".into()),
        ),
    };
    let info = DatabaseInfo {
        root_id: tracked.database_id.to_string(),
        name,
        entry_count: snapshot.as_ref().map(Snapshot::len).map_err(String::clone),
        sync_settings: tracked.sync_settings.clone(),
        key_id: tracked.key_id.to_string(),
    };
    (info, snapshot)
}

async fn dashboard(Extension(session): Extension<Arc<Session>>) -> Html<String> {
    let user = session.user.read().await;
    let mut rows = Vec::new();
    let error = match user.databases().await {
        Ok(tracked) => {
            for row in tracked {
                let db = user
                    .open_database_with_key(&row.database_id, &row.key_id)
                    .await;
                rows.push(database_info(&row, db).await.0);
            }
            None
        }
        Err(_) => Some("Could not read tracked databases on the daemon"),
    };
    Html(templates::dashboard_view(
        &user,
        rows,
        error,
        Some(&session.generation),
    ))
}

async fn database(
    Extension(session): Extension<Arc<Session>>,
    Query(query): Query<DatabaseQuery>,
) -> Response {
    let Ok(id) = ID::parse(&query.id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let user = session.user.read().await;
    let Ok(row) = user.database(&id).await else {
        return unavailable();
    };
    let db = user.open_database_with_key(&id, &row.key_id).await;
    if db.is_err() {
        return unavailable();
    }
    let (info, snapshot) = database_info(&row, db).await;
    Html(templates::database_detail_view(
        info,
        snapshot.map(|snapshot| {
            snapshot
                .tips()
                .iter()
                .take(100)
                .map(ToString::to_string)
                .collect()
        }),
        Some(&session.generation),
    ))
    .into_response()
}

async fn browse(
    Extension(session): Extension<Arc<Session>>,
    RawQuery(query): RawQuery,
) -> Response {
    let user = session.user.read().await;
    accounts::browse_session(&user, query.as_deref()).await
}

async fn preferences(
    Extension(session): Extension<Arc<Session>>,
    headers: HeaderMap,
    Form(input): Form<SyncPreferencesForm>,
) -> Response {
    if let Err(status) = protect_form(&headers, &session, input.generation.as_deref()) {
        return status.into_response();
    }
    let Ok(root) = ID::parse(&input.id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let interval = match forms::interval(&input.interval_seconds) {
        Ok(interval) => interval,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };
    let mut user = session.user.write().await;
    match user
        .set_sync_preferences(&root, input.enabled, input.sync_on_commit, interval)
        .await
    {
        Ok(()) => Redirect::to(&format!("/dashboard/database?id={root}")).into_response(),
        Err(Error::Account(error))
            if matches!(
                *error,
                eidetica::account::AccountError::DatabaseNotTracked { .. }
            ) =>
        {
            unavailable()
        }
        Err(_) => (
            StatusCode::CONFLICT,
            Html(templates::sync_preferences_error(
                "Target unavailable or update not confirmed",
                &root.to_string(),
            )),
        )
            .into_response(),
    }
}

async fn track(
    Extension(session): Extension<Arc<Session>>,
    headers: HeaderMap,
    Form(input): Form<TrackDatabaseForm>,
) -> Response {
    if let Err(status) = protect_form(&headers, &session, input.generation.as_deref()) {
        return status.into_response();
    }
    let Ok(ticket) = input.ticket.parse::<DatabaseTicket>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(permission) = forms::requested_permission(&input.permission) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let root = ticket.database_id();
    let Ok(mut user) = session.join_user.try_lock() else {
        return (StatusCode::CONFLICT, "Another join is in progress.").into_response();
    };
    let Ok(key) = user.get_default_key() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = user
        .join(
            &ticket,
            &key,
            permission,
            SyncSettings::enabled().with_interval(13),
            None,
        )
        .await;
    let (status, title, message, retry) = match &result {
        Ok(_) => (
            StatusCode::OK,
            "Access granted and recorded locally",
            format!(
                "Database {root} was transferred and its local access bookkeeping completed. This does not enroll a device or promise ongoing private replication."
            ),
            false,
        ),
        Err(Error::Sync(error)) => match error.as_ref() {
            SyncError::BootstrapPending { request_id, .. } => (
                StatusCode::ACCEPTED,
                "Access pending approval",
                format!(
                    "Request {request_id} for {root} is pending. No new local access was recorded. Retry explicitly after approval."
                ),
                true,
            ),
            SyncError::BootstrapRejected { request_id, .. } => (
                StatusCode::FORBIDDEN,
                "Access request rejected",
                format!(
                    "Rejection of {request_id} for {root} is terminal. No new local access was recorded."
                ),
                false,
            ),
            _ => join_unconfirmed(),
        },
        Err(_) => join_unconfirmed(),
    };
    (
        status,
        Html(templates::access_result_view(
            title,
            &message,
            retry.then_some((&input.ticket, &input.permission)),
            Some(&session.generation),
        )),
    )
        .into_response()
}

fn join_unconfirmed() -> (StatusCode, &'static str, String, bool) {
    (StatusCode::BAD_GATEWAY, "Access not confirmed", "The operation was denied or its outcome is unknown. Check the current state before retrying.".into(), true)
}

// The shared queue API takes one target and one direct Admin key. Pair it
// with a Database handle bound to that same key for the explicit Auth write.
async fn queue_admin(
    user: &AccountSession,
    instance: &Instance,
    root: &ID,
    keys: &[PublicKey],
) -> Option<(Database, PublicKey, Permission)> {
    let mut best = None;
    for key in keys {
        if let Ok(signer) = user.acting_as(key, None)
            && let Ok(db) = signer.open_database(instance, root).await
            && let Ok(permission) = db.current_permission().await
            && permission.can_admin()
            && best
                .as_ref()
                .is_none_or(|(_, _, current)| permission > *current)
        {
            best = Some((db, key.clone(), permission));
        }
    }
    best
}

async fn queue_targets(user: &AccountSession) -> eidetica::Result<BTreeSet<ID>> {
    let mut roots = BTreeSet::from([user.account().id().clone()]);
    roots.extend(
        user.databases()
            .await?
            .into_iter()
            .map(|row| row.database_id),
    );
    roots.extend(
        user.identities()
            .await?
            .into_iter()
            .filter_map(|(_, identity)| {
                (identity.status == IdentityStatus::Active).then_some(identity.root_id)
            }),
    );
    Ok(roots)
}

async fn requests(Extension(session): Extension<Arc<Session>>) -> Response {
    let user = session.user.read().await;
    let (Ok(roots), Ok(keys)) = (queue_targets(&user).await, user.list_keys()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut pending = Vec::new();
    for root in roots {
        if let Some((_, key, _)) = queue_admin(&user, &session.instance, &root, &keys).await {
            match user.pending_access_requests(&root, &key).await {
                Ok(requests) => pending.extend(requests),
                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            }
        }
    }
    Html(templates::access_requests_view(
        &pending,
        Some(&session.generation),
    ))
    .into_response()
}

async fn decide(
    Extension(session): Extension<Arc<Session>>,
    headers: HeaderMap,
    Form(input): Form<AccessDecisionForm>,
) -> Response {
    if let Err(status) = protect_form(&headers, &session, input.generation.as_deref()) {
        return status.into_response();
    }
    let Ok(root) = ID::parse(&input.database_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let reject = match input.decision.as_str() {
        "approve" => false,
        "reject" => true,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let user = session.user.read().await;
    let (Ok(roots), Ok(keys)) = (queue_targets(&user).await, user.list_keys()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !roots.contains(&root) {
        return unavailable();
    }
    let Some((db, key, permission)) = queue_admin(&user, &session.instance, &root, &keys).await
    else {
        return unavailable();
    };
    let Ok(pending) = user.pending_access_requests(&root, &key).await else {
        return unavailable();
    };
    let Some((id, request)) = pending
        .iter()
        .find(|(id, request)| *id == input.request_id && request.tree_id == root)
    else {
        return unavailable();
    };
    let result = if reject {
        user.reject_access_request(&root, id, &key).await
    } else if permission < request.requested_permission {
        Err(AuthError::PermissionDenied {
            reason: "Grant exceeds the acting key's authority".into(),
        }
        .into())
    } else {
        match user.complete_access_request(&root, id, &key).await {
            // Only a still-pending request with insufficient authority needs
            // a separate signed Auth write. Never grant on a generic failure.
            Err(Error::Sync(error)) if matches!(*error, SyncError::AccessGrantRequired) => {
                match grant(&db, request).await {
                    Ok(()) => user.complete_access_request(&root, id, &key).await,
                    Err(error) => Err(error),
                }
            }
            result => result,
        }
    };
    match result {
        Ok(()) if reject => Html(templates::access_result_page("Request rejected", "Rejection is terminal; no access was granted by this decision.", None)).into_response(),
        Ok(()) => Html(templates::access_result_page("Request approved", "The requester must explicitly retry to transfer the database and record local access.", None)).into_response(),
        Err(_) => (StatusCode::CONFLICT, Html(templates::access_result_page("Decision not confirmed", "A grant and its queue decision are separate writes. Refresh the queue and check current database Auth before retrying. The dashboard does not replace existing grants.", None))).into_response(),
    }
}

async fn grant(db: &Database, request: &BootstrapRequest) -> eidetica::Result<()> {
    let tx = db.new_transaction().await?;
    let settings = tx.get_settings()?;
    let auth = settings.auth_snapshot().await?;
    match auth.get_key_by_pubkey(&request.requesting_pubkey) {
        // The native finish operation checks whether the current grant satisfies
        // the request. Do not upsert an existing key (including a revoked key).
        Ok(_) => return Ok(()),
        Err(Error::Auth(error)) if matches!(*error, AuthError::KeyNotFound { .. }) => {}
        Err(error) => return Err(error),
    }
    if auth
        .as_doc()
        .is_tombstone(format!("keys.{}", request.requesting_pubkey))
    {
        return Err(AuthError::PermissionDenied {
            reason: "Grant was previously removed".into(),
        }
        .into());
    }
    settings
        .set_auth_key(
            &request.requesting_pubkey,
            AuthKey::active(
                Some(&request.requesting_key_name),
                request.requested_permission,
            ),
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

fn unavailable() -> Response {
    (StatusCode::NOT_FOUND, "Target inaccessible or unavailable.").into_response()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod origin_tests {
    use super::*;

    fn headers(host: &str, origin: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::HOST, host.parse().unwrap());
        if let Some(origin) = origin {
            headers.insert(axum::http::header::ORIGIN, origin.parse().unwrap());
        }
        headers
    }

    #[test]
    fn form_posts_require_same_origin() {
        let host = "127.0.0.1:3000";
        assert_eq!(
            form_origin(&headers(host, None)),
            Err(StatusCode::FORBIDDEN)
        );
        for bad in ["http://elsewhere:3000", "http://127.0.0.1:3001", "null"] {
            assert_eq!(
                form_origin(&headers(host, Some(bad))),
                Err(StatusCode::FORBIDDEN),
                "accepted {bad}"
            );
        }
        assert_eq!(
            form_origin(&headers(host, Some("http://127.0.0.1:3000"))),
            Ok(())
        );
    }

    #[test]
    fn form_origin_applies_default_ports() {
        let proxied = headers("db.example.com", Some("https://db.example.com"));
        assert_eq!(form_origin(&proxied), Ok(()));
        let downgraded = headers("db.example.com", Some("http://db.example.com:443"));
        assert_eq!(form_origin(&downgraded), Err(StatusCode::FORBIDDEN));
        assert_eq!(
            form_origin(&headers("[::1]:3000", Some("http://[::1]:3000"))),
            Ok(())
        );
        assert_eq!(form_origin(&headers("[::1]", Some("http://[::1]"))), Ok(()));
    }
}
