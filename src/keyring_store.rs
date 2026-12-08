//! Cross-platform OS keyring wrapper for manually configured accounts.
//!
//! Uses Linux Secret Service (pure-Rust `zbus` + `crypto-rust`), macOS Keychain,
//! or Windows Credential Manager so passwords never need to be stored in `config.toml`.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use crate::error::{FolioError, Result};
use crate::sanitize::SecretString;

const SERVICE_PREFIX: &str = "folio-mcp";

/// Upper bound on asynchronous OS keyring lookups so a locked Secret Service / Keychain prompt
/// cannot permanently wedge the sequential MCP stdio server.
const KEYRING_LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum number of concurrent OS keyring worker threads allowed in flight at once.
///
/// Held inside each spawned OS worker thread until the blocking OS call returns so repeated
/// timed-out lookups on a locked keyring cannot spawn unbounded OS threads.
const MAX_INFLIGHT_KEYRING_OPS: usize = 4;

static INFLIGHT_KEYRING_OPS: LazyLock<Arc<AtomicUsize>> =
    LazyLock::new(|| Arc::new(AtomicUsize::new(0)));

/// Builds the keyring service identifier for an account service (`imap`, `caldav`, `carddav`).
#[must_use]
pub fn keyring_service(service: &str) -> String {
    format!("{SERVICE_PREFIX}:{service}")
}

fn missing_secret_error(account_id: &str, service: &str) -> FolioError {
    FolioError::Backend(format!(
        "missing keyring secret for account '{account_id}' ({service}). \
         Store one with `folio-mcp secret set {account_id} --service {service}`"
    ))
}

fn lookup_keyring_entry(
    svc: &str,
    account: &str,
    service_name: &str,
) -> Result<Option<SecretString>> {
    let entry = keyring::Entry::new(svc, account)
        .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
    match entry.get_password() {
        Ok(password) => Ok(Some(SecretString::new(password))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(err) => Err(FolioError::Backend(format!(
            "keyring lookup failed for account '{account}' ({service_name}): {err}"
        ))),
    }
}

/// Attempts to retrieve a secret for `(account_id, service)` from the OS keyring.
///
/// Returns `Ok(None)` **only** when the OS keyring reports [`keyring::Error::NoEntry`].
/// All other keyring errors (locked keyring, denied access, platform failures, ambiguous entries)
/// are returned immediately as `Err(FolioError::Backend(_))`.
///
/// Executes on a dedicated OS thread without an attached Tokio runtime context so
/// Linux `keyring` (`secret_service::blocking` / `zbus::blocking`) never triggers a
/// nested-runtime panic when called from inside `#[tokio::main]` or async code.
pub fn try_get_secret(account_id: &str, service: &str) -> Result<Option<SecretString>> {
    let svc = keyring_service(service);
    let account = account_id.to_string();
    let service_name = service.to_string();
    run_on_os_thread(move || lookup_keyring_entry(&svc, &account, &service_name))
}

/// Retrieves a secret for `(account_id, service)` from the OS keyring.
pub fn get_secret(account_id: &str, service: &str) -> Result<SecretString> {
    try_get_secret(account_id, service)?.ok_or_else(|| missing_secret_error(account_id, service))
}

/// Asynchronous wrapper around [`try_get_secret`] that runs on a dedicated OS thread without
/// pinning Tokio's blocking pool, enforces a 15-second lookup timeout, and caps concurrent
/// in-flight OS keyring workers to prevent wedged keyring prompts from exhausting threads.
pub async fn try_get_secret_async(account_id: &str, service: &str) -> Result<Option<SecretString>> {
    let svc = keyring_service(service);
    let account = account_id.to_string();
    let service_name = service.to_string();
    run_on_os_thread_async(
        &INFLIGHT_KEYRING_OPS,
        MAX_INFLIGHT_KEYRING_OPS,
        KEYRING_LOOKUP_TIMEOUT,
        move || lookup_keyring_entry(&svc, &account, &service_name),
    )
    .await
}

/// Asynchronous wrapper around [`get_secret`] that avoids blocking Tokio runtime worker threads.
pub async fn get_secret_async(account_id: &str, service: &str) -> Result<SecretString> {
    try_get_secret_async(account_id, service)
        .await?
        .ok_or_else(|| missing_secret_error(account_id, service))
}

/// Looks up a keyring secret across `services` in priority order, falling back ONLY on `NoEntry`.
///
/// Any non-`NoEntry` keyring error aborts immediately without invoking fallback lookups.
/// If every candidate service is absent, the error reports the primary service (`services[0]`).
pub async fn get_secret_with_fallbacks_async(
    account_id: &str,
    services: &[&str],
) -> Result<SecretString> {
    let account = account_id.to_string();
    resolve_secret_with_fallbacks(account_id, services, move |service| {
        let account = account.clone();
        async move { try_get_secret_async(&account, &service).await }
    })
    .await
}

async fn resolve_secret_with_fallbacks<F, Fut>(
    account_id: &str,
    services: &[&str],
    mut lookup: F,
) -> Result<SecretString>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Option<SecretString>>>,
{
    let Some(&primary) = services.first() else {
        return Err(FolioError::InvalidArgument(
            "at least one keyring service must be specified".into(),
        ));
    };
    for &service in services {
        if let Some(secret) = lookup(service.to_string()).await? {
            return Ok(secret);
        }
    }
    Err(missing_secret_error(account_id, primary))
}

/// Stores a secret for `(account_id, service)` in the OS keyring.
pub fn set_secret(account_id: &str, service: &str, secret: &SecretString) -> Result<()> {
    let svc = keyring_service(service);
    let account = account_id.to_string();
    let secret_clone = secret.clone();
    run_on_os_thread(move || {
        let entry = keyring::Entry::new(&svc, &account)
            .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
        entry
            .set_password(secret_clone.expose())
            .map_err(|err| FolioError::Backend(format!("failed to save keyring secret: {err}")))
    })
}

/// Deletes a stored secret for `(account_id, service)` from the OS keyring.
pub fn delete_secret(account_id: &str, service: &str) -> Result<()> {
    let svc = keyring_service(service);
    let account = account_id.to_string();
    run_on_os_thread(move || {
        let entry = keyring::Entry::new(&svc, &account)
            .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
        entry
            .delete_credential()
            .map_err(|err| FolioError::Backend(format!("failed to delete keyring secret: {err}")))
    })
}

struct InflightGuard(Arc<AtomicUsize>);

impl InflightGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        loop {
            let current = counter.load(Ordering::Acquire);
            if current >= max {
                return None;
            }
            if counter
                .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(Self(Arc::clone(counter)));
            }
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn run_on_os_thread_async<T, F>(
    inflight: &Arc<AtomicUsize>,
    max_inflight: usize,
    timeout: Duration,
    f: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let guard = InflightGuard::try_acquire(inflight, max_inflight).ok_or_else(|| {
        FolioError::Backend(
            "too many OS keyring lookups in flight (is your OS keyring locked?)".into(),
        )
    })?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("folio-keyring".into())
        .spawn(move || {
            // Declare `tx` before `guard` so even if `f()` panics, `guard` drops first
            // (releasing the in-flight slot) before `tx` drops and wakes the awaiting caller.
            let tx = tx;
            let guard = guard;
            let result = f();
            drop(guard);
            let _ = tx.send(result);
        })
        .map_err(|err| {
            FolioError::Backend(format!("failed to spawn OS keyring worker thread: {err}"))
        })?;

    tokio::time::timeout(timeout, rx)
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "OS keyring lookup timed out after {}s (is your OS keyring unlocked?)",
                timeout.as_secs()
            ))
        })?
        .map_err(|_| FolioError::Backend("OS keyring worker thread panicked".into()))?
}

fn run_on_os_thread<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let handle = std::thread::Builder::new()
        .name("folio-keyring".into())
        .spawn(f)
        .map_err(|err| {
            FolioError::Backend(format!("failed to spawn OS keyring worker thread: {err}"))
        })?;
    handle
        .join()
        .map_err(|_| FolioError::Backend("OS keyring worker thread panicked".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex, mpsc};

    #[test]
    fn keyring_service_prefixes_namespace() {
        assert_eq!(keyring_service("imap"), "folio-mcp:imap");
        assert_eq!(keyring_service("caldav"), "folio-mcp:caldav");
    }

    #[tokio::test]
    async fn keyring_lookup_inside_tokio_runtime_does_not_panic() {
        // Must return Err(FolioError::Backend) for an absent key instead of panicking with
        // "Cannot start a runtime from within a runtime" on Linux Secret Service.
        let missing = format!("folio-mcp-nonexistent-key-{}", std::process::id());
        assert!(get_secret(&missing, "imap").is_err());
        assert!(get_secret_async(&missing, "imap").await.is_err());
    }

    #[tokio::test]
    async fn async_keyring_timeout_and_inflight_cap_bound_wedged_workers() {
        let inflight = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();

        let timed_out =
            run_on_os_thread_async(&inflight, 1, Duration::from_millis(40), move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                let _ = done_tx.send(());
                Ok::<usize, FolioError>(7)
            })
            .await
            .expect_err("wedged worker must time out");

        assert!(matches!(timed_out, FolioError::Backend(_)));
        assert!(
            timed_out.to_string().contains("timed out"),
            "unexpected timeout error: {timed_out}"
        );

        // Wait deterministically until the worker has entered the closure, then verify the
        // in-flight cap rejects new lookups immediately without spawning another thread.
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker should start");
        assert_eq!(inflight.load(Ordering::Acquire), 1);

        let capped = run_on_os_thread_async(&inflight, 1, Duration::from_secs(5), || Ok(99usize))
            .await
            .expect_err("saturated in-flight cap must reject immediately");
        assert!(
            capped.to_string().contains("too many OS keyring lookups"),
            "unexpected cap error: {capped}"
        );

        // Unblock the wedged worker and wait deterministically for its RAII guard to release.
        drop(release_tx);
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker should finish after release");

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while inflight.load(Ordering::Acquire) != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "in-flight slot was not released"
            );
            tokio::task::yield_now().await;
        }

        let value = run_on_os_thread_async(&inflight, 1, Duration::from_secs(2), || Ok(42usize))
            .await
            .expect("lookup should succeed once slot is released");
        assert_eq!(value, 42);
        assert_eq!(inflight.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn async_keyring_worker_panic_releases_inflight_slot() {
        let inflight = Arc::new(AtomicUsize::new(0));
        let err = run_on_os_thread_async(&inflight, 1, Duration::from_secs(2), || -> Result<()> {
            panic!("simulated keyring panic");
        })
        .await
        .expect_err("panicking worker must return backend error");

        assert!(err.to_string().contains("panicked"));
        assert_eq!(inflight.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn fallback_aborts_immediately_on_backend_error() {
        let visited = Arc::new(Mutex::new(Vec::<String>::new()));
        let visited_clone = Arc::clone(&visited);
        let err =
            resolve_secret_with_fallbacks("fastmail", &["carddav", "caldav", "imap"], move |svc| {
                let visited = Arc::clone(&visited_clone);
                async move {
                    visited.lock().expect("lock").push(svc.clone());
                    Err(FolioError::Backend(format!("keychain locked for {svc}")))
                }
            })
            .await
            .expect_err("backend error must abort fallback chain");

        assert!(err.to_string().contains("keychain locked"));
        assert!(!err.to_string().contains("missing keyring secret"));
        assert_eq!(*visited.lock().expect("lock"), vec!["carddav".to_string()]);
    }

    #[tokio::test]
    async fn fallback_proceeds_on_no_entry_and_cites_primary_service_when_all_missing() {
        let visited = Arc::new(Mutex::new(Vec::<String>::new()));
        let visited_clone = Arc::clone(&visited);
        let err =
            resolve_secret_with_fallbacks("fastmail", &["carddav", "caldav", "imap"], move |svc| {
                let visited = Arc::clone(&visited_clone);
                async move {
                    visited.lock().expect("lock").push(svc);
                    Ok(None)
                }
            })
            .await
            .expect_err("all missing must error");

        let msg = err.to_string();
        assert!(msg.contains("--service carddav"), "unexpected msg: {msg}");
        assert!(!msg.contains("--service imap"), "unexpected msg: {msg}");
        assert_eq!(
            *visited.lock().expect("lock"),
            vec![
                "carddav".to_string(),
                "caldav".to_string(),
                "imap".to_string()
            ]
        );

        let found =
            resolve_secret_with_fallbacks("fastmail", &["smtp", "imap"], |svc| async move {
                if svc == "imap" {
                    Ok(Some(SecretString::new("shared-app-pw")))
                } else {
                    Ok(None)
                }
            })
            .await
            .expect("should fall back to imap on NoEntry");
        assert_eq!(found.expose(), "shared-app-pw");
    }
}
