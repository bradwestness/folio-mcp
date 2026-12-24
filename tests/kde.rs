//! Cross-platform offline fixtures for KDE `KAccounts` (`accounts.db`) and Akonadi (`KConfig`)
//! plus live Linux wire-level `zbus` peer-to-peer D-Bus integration tests for `KWallet` and
//! `signond`.

use std::fs;
use std::path::Path;

use folio_mcp::config::{AppConfig, DiscoveryConfig};
use folio_mcp::error::FolioError;
use folio_mcp::kde::akonadi::discover_akonadi_from_dir;
use folio_mcp::kde::kaccounts::discover_kaccounts_from_db;
use folio_mcp::kde::{KdeAuthSource, discover_accounts_from_config_dir};
use folio_mcp::model::AccountSource;
use rusqlite::Connection;
use tempfile::tempdir;

fn write_full_kaccounts_db(path: &Path) {
    let conn = Connection::open(path).expect("open sqlite");
    conn.execute_batch(
        "CREATE TABLE Accounts (
             id INTEGER PRIMARY KEY,
             name TEXT,
             provider TEXT,
             enabled INTEGER
         );
         CREATE TABLE Services (
             id INTEGER PRIMARY KEY,
             name TEXT
         );
         CREATE TABLE Enabled (
             account INTEGER,
             service INTEGER
         );
         CREATE TABLE Settings (
             account INTEGER,
             service INTEGER,
             key TEXT,
             type TEXT,
             value TEXT
         );

         INSERT INTO Services (id, name) VALUES
             (1, 'google-imap'),
             (2, 'google-calendar'),
             (3, 'google-contacts'),
             (4, 'google-tasks'),
             (5, 'nextcloud-dav');

         -- Account 1: Google with mail/cal/tasks enabled, contacts explicitly disabled.
         INSERT INTO Accounts (id, name, provider, enabled)
             VALUES (1, 'alice@gmail.com', 'google', 1);
         INSERT INTO Enabled (account, service) VALUES (1, 1), (1, 2), (1, 4);
         INSERT INTO Settings (account, service, key, type, value) VALUES
             (1, 0, 'CredentialsId', 'u', '42'),
             (1, 0, 'auth/method', 's', 'oauth2'),
             (1, 0, 'auth/mechanism', 's', 'web_server'),
             (1, 0, 'auth/oauth2/web_server/ClientId', 's', 'public-client-id'),
             (1, 0, 'auth/oauth2/web_server/ClientSecret', 's', 'SUPER-SECRET-NEVER-COPY'),
             (1, 3, 'enabled', 'b', 'false');

         -- Account 2: Nextcloud DAV account.
         INSERT INTO Accounts (id, name, provider, enabled)
             VALUES (2, 'Work Cloud', 'nextcloud', 1);
         INSERT INTO Enabled (account, service) VALUES (2, 5);
         INSERT INTO Settings (account, service, key, type, value) VALUES
             (2, 0, 'CredentialsId', 'u', '99'),
             (2, 0, 'username', 's', 'alice'),
             (2, 0, 'dav/host', 's', 'cloud.example.com'),
             (2, 5, 'dav/storagePath', 's', '/remote.php/dav/');

         -- Account 3: Disabled account (must be skipped).
         INSERT INTO Accounts (id, name, provider, enabled)
             VALUES (3, 'disabled@gmail.com', 'google', 0);

         -- Account 4: Malformed path-traversal Google email (must be rejected).
         INSERT INTO Accounts (id, name, provider, enabled)
             VALUES (4, 'bad/../user@gmail.com', 'google', 1);

         -- Account 5: Insecure http:// DAV host with userinfo (must be rejected).
         INSERT INTO Accounts (id, name, provider, enabled)
             VALUES (5, 'Unsafe Cloud', 'nextcloud', 1);
         INSERT INTO Settings (account, service, key, type, value) VALUES
             (5, 0, 'dav/host', 's', 'http://user:pass@evil.example.com');",
    )
    .expect("seed kaccounts db");
}

#[test]
fn kaccounts_full_schema_maps_google_and_nextcloud_and_strips_client_secret() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("accounts.db");
    write_full_kaccounts_db(&db_path);

    let accounts = discover_kaccounts_from_db(&db_path).expect("discover kaccounts");
    assert_eq!(accounts.len(), 2);

    let google = &accounts[0];
    assert_eq!(google.summary.id, "kaccounts_1");
    assert_eq!(google.summary.source, AccountSource::KdeKAccounts);
    assert_eq!(google.summary.email.as_deref(), Some("alice@gmail.com"));
    assert!(google.summary.capabilities.mail);
    assert!(google.summary.capabilities.calendar);
    assert!(!google.summary.capabilities.contacts);
    assert!(google.summary.capabilities.tasks);
    assert!(google.google_tasks_enabled);
    assert_eq!(google.imap_host.as_deref(), Some("imap.gmail.com"));
    assert_eq!(google.imap_port, 993);
    assert!(google.imap_use_tls);
    assert_eq!(
        google.smtp.as_ref().map(|s| (s.host.as_str(), s.port)),
        Some(("smtp.gmail.com", 465))
    );
    assert_eq!(
        google.caldav_url.as_deref(),
        Some("https://apidata.googleusercontent.com/caldav/v2/alice@gmail.com/events")
    );
    assert_eq!(google.carddav_url, None);

    match &google.auth_source {
        KdeAuthSource::Signon(spec) => {
            assert_eq!(spec.credentials_id, 42);
            assert_eq!(spec.method, "oauth2");
            assert_eq!(spec.mechanism, "web_server");
            assert_eq!(
                spec.oauth_params.get("ClientId").map(String::as_str),
                Some("public-client-id")
            );
            assert!(!spec.oauth_params.contains_key("ClientSecret"));
        }
        other => panic!("expected Signon auth source, got {other:?}"),
    }

    let nextcloud = &accounts[1];
    assert_eq!(nextcloud.summary.id, "kaccounts_2");
    assert_eq!(nextcloud.summary.provider, "nextcloud");
    assert!(!nextcloud.summary.capabilities.mail);
    assert!(nextcloud.summary.capabilities.calendar);
    assert!(nextcloud.summary.capabilities.contacts);
    assert!(nextcloud.summary.capabilities.tasks);
    assert_eq!(
        nextcloud.caldav_url.as_deref(),
        Some("https://cloud.example.com/remote.php/dav/")
    );
    assert_eq!(
        nextcloud.carddav_url.as_deref(),
        Some("https://cloud.example.com/remote.php/dav/")
    );
    assert_eq!(nextcloud.dav_username.as_deref(), Some("alice"));
    assert!(matches!(
        nextcloud.auth_source,
        KdeAuthSource::Signon(ref s) if s.credentials_id == 99 && s.method == "password"
    ));
}

#[test]
fn kaccounts_minimal_schema_with_account_id_and_keyring_fallback() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("accounts.db");
    let conn = Connection::open(&db_path).expect("open sqlite");
    conn.execute_batch(
        "CREATE TABLE Accounts (
             account_id INTEGER PRIMARY KEY,
             name TEXT,
             provider TEXT,
             enabled INTEGER
         );
         CREATE TABLE Settings (
             account INTEGER,
             service INTEGER,
             key TEXT,
             value TEXT
         );
         INSERT INTO Accounts (account_id, name, provider, enabled)
             VALUES (7, 'bob@fastmail.com', 'generic', 1);
         INSERT INTO Settings (account, service, key, value) VALUES
             (7, 0, 'imap/host', 'imap.fastmail.com:993');",
    )
    .expect("seed minimal db");
    drop(conn);

    let accounts = discover_kaccounts_from_db(&db_path).expect("discover minimal");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].summary.id, "kaccounts_7");
    assert_eq!(accounts[0].imap_host.as_deref(), Some("imap.fastmail.com"));
    assert_eq!(accounts[0].imap_port, 993);
    assert!(accounts[0].imap_use_tls);
    assert_eq!(accounts[0].auth_source, KdeAuthSource::KeyringOnly);
}

#[test]
fn kaccounts_missing_db_is_empty_and_directory_or_broken_symlink_fails_closed() {
    let dir = tempdir().expect("tempdir");
    let missing = dir.path().join("absent.db");
    let empty = discover_kaccounts_from_db(&missing).expect("missing db yields empty");
    assert_eq!(empty.len(), 0);

    let dir_err = discover_kaccounts_from_db(dir.path()).expect_err("directory rejected");
    assert!(matches!(dir_err, FolioError::Config(_)));

    #[cfg(unix)]
    {
        let broken = dir.path().join("broken.db");
        std::os::unix::fs::symlink(dir.path().join("nowhere.db"), &broken).expect("symlink");
        let sym_err = discover_kaccounts_from_db(&broken).expect_err("broken symlink rejected");
        assert!(matches!(sym_err, FolioError::Config(_)));
    }
}

fn seed_akonadi_fixtures(dir: &Path, outside: &Path) {
    fs::write(
        dir.join("mailtransports"),
        "[Transport 101]\n\
         host=smtp.fastmail.com\n\
         port=465\n\
         user=alice@fastmail.com\n\
         encryption=SSL\n\
         type=0\n",
    )
    .expect("write mailtransports");

    fs::write(
        dir.join("akonadi_imap_resource_0rc"),
        "[network]\n\
         ImapServer=imap.fastmail.com\n\
         ImapPort=993\n\
         Safety=SSL\n\
         UserName=alice@fastmail.com\n\
         AccountName=Fastmail\\sPersonal\n",
    )
    .expect("write imap 0");

    // Plaintext remote IMAP must be rejected.
    fs::write(
        dir.join("akonadi_imap_resource_1rc"),
        "[network]\n\
         ImapServer=imap.insecure.example.com\n\
         ImapPort=143\n\
         Safety=None\n\
         UserName=bob@insecure.example.com\n",
    )
    .expect("write imap 1");

    // Localhost unencrypted IMAP is permitted for loopback tests.
    fs::write(
        dir.join("akonadi_imap_resource_2rc"),
        "[network]\n\
         ImapServer=127.0.0.1\n\
         ImapPort=1143\n\
         Safety=None\n\
         UserName=local@localhost\n",
    )
    .expect("write imap 2");

    // DAV groupware resource with valid HTTPS CalDAV/CardDAV + ignored plaintext URL + bidi char.
    fs::write(
        dir.join("akonadi_davgroupware_resource_0rc"),
        "[General]\n\
         displayName=Work\u{202E}DAV\n\
         defaultUsername=alice\n\
         remoteUrls=CalDav|https://dav.example.com/cal/,CardDav|https://dav.example.com/addr/,CalDav|http://evil.example.com/cal/\n",
    )
    .expect("write dav 0");

    // Symlink escaping config_dir must be ignored.
    #[cfg(unix)]
    {
        let escaped_target = outside.join("escaped.rc");
        fs::write(
            &escaped_target,
            "[network]\nImapServer=imap.escaped.example\nImapPort=993\nSafety=SSL\n",
        )
        .expect("write escaped target");
        std::os::unix::fs::symlink(&escaped_target, dir.join("akonadi_imap_resource_9rc"))
            .expect("symlink escape");
    }
    #[cfg(not(unix))]
    let _ = outside;
}

#[test]
fn akonadi_parses_imap_smtp_dav_and_rejects_insecure_remote_and_symlink_escapes() {
    let dir = tempdir().expect("tempdir");
    let outside = tempdir().expect("outside tempdir");
    seed_akonadi_fixtures(dir.path(), outside.path());

    let accounts = discover_akonadi_from_dir(dir.path());
    let ids: Vec<&str> = accounts.iter().map(|a| a.summary.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "akonadi_davgroupware_resource_0",
            "akonadi_imap_resource_0",
            "akonadi_imap_resource_2",
        ]
    );

    let dav = &accounts[0];
    assert_eq!(dav.summary.source, AccountSource::KdeAkonadi);
    assert_eq!(dav.summary.name, "WorkDAV [Akonadi DAV]");
    assert_eq!(
        dav.caldav_url.as_deref(),
        Some("https://dav.example.com/cal/")
    );
    assert_eq!(
        dav.carddav_url.as_deref(),
        Some("https://dav.example.com/addr/")
    );

    let imap0 = &accounts[1];
    assert_eq!(imap0.summary.name, "Fastmail Personal [Akonadi]");
    assert!(imap0.imap_use_tls);
    assert_eq!(
        imap0.smtp.as_ref().map(|s| (s.host.as_str(), s.port)),
        Some(("smtp.fastmail.com", 465))
    );
    match &imap0.auth_source {
        KdeAuthSource::KWallet { primary, smtp } => {
            assert!(primary.folders.iter().any(|f| f == "imap"));
            assert!(
                primary
                    .keys
                    .iter()
                    .any(|k| k == "akonadi_imap_resource_0rc")
            );
            let smtp_spec = smtp.as_ref().expect("matched SMTP KWallet spec");
            assert!(smtp_spec.folders.iter().any(|f| f == "mailtransport"));
            assert!(smtp_spec.keys.iter().any(|k| k == "101"));
        }
        other => panic!("expected KWallet auth source, got {other:?}"),
    }

    let imap2 = &accounts[2];
    assert!(!imap2.imap_use_tls);
    assert_eq!(imap2.imap_port, 1143);
}

#[test]
fn combined_kde_discovery_merges_kaccounts_and_akonadi_and_config_defaults_enabled() {
    let dir = tempdir().expect("tempdir");
    let libacct_dir = dir.path().join("libaccounts-glib");
    fs::create_dir_all(&libacct_dir).expect("mkdir");
    write_full_kaccounts_db(&libacct_dir.join("accounts.db"));
    fs::write(
        dir.path().join("akonadi_imap_resource_0rc"),
        "[network]\nImapServer=imap.example.com\nImapPort=993\nSafety=SSL\nUserName=me@example.com\n",
    )
    .expect("write imap");

    let all = discover_accounts_from_config_dir(dir.path());
    let ids: Vec<&str> = all.iter().map(|a| a.summary.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["akonadi_imap_resource_0", "kaccounts_1", "kaccounts_2"]
    );

    assert!(DiscoveryConfig::default().kde_accounts);
    let parsed: AppConfig =
        toml::from_str("[discovery]\nkde_accounts = false\n").expect("parse config");
    assert!(!parsed.discovery.kde_accounts);
}

#[test]
fn akonadi_smtp_never_cross_binds_different_user_or_public_suffix_collision() {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("mailtransports"),
        "[Transport 101]\n\
         host=smtp.fastmail.com\n\
         port=465\n\
         user=alice@fastmail.com\n\
         encryption=SSL\n\
         [Transport 202]\n\
         host=smtp.alice.co.uk\n\
         port=465\n\
         encryption=SSL\n\
         [Transport 303]\n\
         host=smtp.shared.example\n\
         port=465\n\
         encryption=SSL\n\
         [Transport 404]\n\
         host=smtp.tenant-a.hosted.com\n\
         port=465\n\
         encryption=SSL\n",
    )
    .expect("write mailtransports");

    // 0: Alice matches her own Fastmail transport.
    fs::write(
        dir.path().join("akonadi_imap_resource_0rc"),
        "[network]\nImapServer=imap.fastmail.com\nSafety=SSL\nUserName=alice@fastmail.com\n",
    )
    .expect("write imap 0");

    // 1: Bob on the same provider MUST NOT inherit Alice's SMTP transport or KWallet key.
    fs::write(
        dir.path().join("akonadi_imap_resource_1rc"),
        "[network]\nImapServer=imap.fastmail.com\nSafety=SSL\nUserName=bob@fastmail.com\n",
    )
    .expect("write imap 1");

    // 2: Bob on bob.co.uk MUST NOT collide with smtp.alice.co.uk over `co.uk`.
    fs::write(
        dir.path().join("akonadi_imap_resource_2rc"),
        "[network]\nImapServer=imap.bob.co.uk\nSafety=SSL\nUserName=bob@bob.co.uk\n",
    )
    .expect("write imap 2");

    // 3: Alice on alice.co.uk matches the userless transport on alice.co.uk.
    fs::write(
        dir.path().join("akonadi_imap_resource_3rc"),
        "[network]\nImapServer=imap.alice.co.uk\nSafety=SSL\nUserName=alice@alice.co.uk\n",
    )
    .expect("write imap 3");

    // 4: Carol on shared.example matches the userless transport on shared.example.
    fs::write(
        dir.path().join("akonadi_imap_resource_4rc"),
        "[network]\nImapServer=imap.shared.example\nSafety=SSL\nUserName=carol@shared.example\n",
    )
    .expect("write imap 4");

    // 5: Dave on tenant-b.hosted.com MUST NOT match smtp.tenant-a.hosted.com.
    fs::write(
        dir.path().join("akonadi_imap_resource_5rc"),
        "[network]\nImapServer=imap.tenant-b.hosted.com\nSafety=SSL\nUserName=dave@tenant-b.hosted.com\n",
    )
    .expect("write imap 5");

    let accounts = discover_akonadi_from_dir(dir.path());
    assert_eq!(accounts.len(), 6);

    assert_eq!(
        accounts[0].smtp.as_ref().map(|s| s.host.as_str()),
        Some("smtp.fastmail.com")
    );
    assert!(matches!(
        &accounts[0].auth_source,
        KdeAuthSource::KWallet { smtp: Some(spec), .. } if spec.keys == vec!["101"]
    ));

    assert_eq!(accounts[1].smtp, None);
    assert!(matches!(
        &accounts[1].auth_source,
        KdeAuthSource::KWallet { smtp: None, .. }
    ));

    assert_eq!(accounts[2].smtp, None);
    assert_eq!(
        accounts[3].smtp.as_ref().map(|s| s.host.as_str()),
        Some("smtp.alice.co.uk")
    );
    assert_eq!(
        accounts[4].smtp.as_ref().map(|s| s.host.as_str()),
        Some("smtp.shared.example")
    );
    assert_eq!(accounts[5].smtp, None);
}

#[test]
fn akonadi_dav_caps_and_deduplicates_kwallet_candidate_keys() {
    let dir = tempdir().expect("tempdir");
    let mut urls: Vec<String> = (0..60)
        .map(|i| format!("CalDav|https://dav.example.com/cal/{i}/"))
        .collect();
    // Duplicate URL plus late CardDAV URL beyond the 32-key cap.
    urls.push("CalDav|https://dav.example.com/cal/0/".to_string());
    urls.push("CardDav|https://dav.example.com/card/primary/".to_string());

    fs::write(
        dir.path().join("akonadi_davgroupware_resource_0rc"),
        format!("[General]\nremoteUrls={}\n", urls.join(",")),
    )
    .expect("write dav rc");

    let accounts = discover_akonadi_from_dir(dir.path());
    assert_eq!(accounts.len(), 1);
    let dav = &accounts[0];
    assert_eq!(
        dav.caldav_url.as_deref(),
        Some("https://dav.example.com/cal/0/")
    );
    assert_eq!(
        dav.carddav_url.as_deref(),
        Some("https://dav.example.com/card/primary/")
    );
    match &dav.auth_source {
        KdeAuthSource::KWallet { primary, .. } => {
            assert!(
                primary.keys.len() <= 32,
                "expected <= 32 keys, got {}",
                primary.keys.len()
            );
            assert!(primary.keys.contains(
                &"akonadi_davgroupware_resource_0,https://dav.example.com/cal/0/".to_string()
            ));
            assert!(
                primary.keys.contains(
                    &"akonadi_davgroupware_resource_0,https://dav.example.com/card/primary/"
                        .to_string()
                )
            );
            assert!(
                primary
                    .keys
                    .contains(&"akonadi_davgroupware_resource_0rc".to_string())
            );
            assert!(
                primary
                    .keys
                    .contains(&"akonadi_davgroupware_resource_0".to_string())
            );
        }
        other => panic!("expected KWallet auth source, got {other:?}"),
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::used_underscore_binding, clippy::needless_pass_by_value)]
mod linux_dbus_mocks {
    use std::collections::{BTreeMap, HashMap};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use folio_mcp::kde::kwallet::{
        KWALLET5_PATH, KWALLET6_PATH, KWalletStatus, MAX_KWALLET_FOLDERS, MAX_KWALLET_KEYS,
        probe_kwallet_status_with_connection, read_password_with_connection,
    };
    use folio_mcp::kde::signon::{
        SIGNON_NO_UI_POLICY, SIGNON_PATH, fetch_signon_auth_with_connection,
    };
    use folio_mcp::kde::{KWalletKeySpec, SignonSpec};
    use folio_mcp::model::AuthMethod;
    use zbus::{Connection, Guid, OwnedObjectPath, OwnedVariant, Variant};

    struct MockKWallet {
        wallet_name: String,
        is_open: bool,
        passwords: HashMap<(String, String), String>,
        open_calls: Arc<AtomicUsize>,
        close_calls: Arc<AtomicUsize>,
    }

    #[zbus::interface(name = "org.kde.KWallet")]
    impl MockKWallet {
        #[zbus(name = "networkWallet")]
        fn network_wallet(&self) -> String {
            self.wallet_name.clone()
        }

        #[zbus(name = "isOpen")]
        fn is_open(&self, wallet: &str) -> bool {
            self.is_open && wallet == self.wallet_name
        }

        #[zbus(name = "open")]
        fn open(&self, _wallet: &str, _wid: i64, _app: &str) -> i32 {
            self.open_calls.fetch_add(1, Ordering::SeqCst);
            77
        }

        #[zbus(name = "readPassword")]
        fn read_password(&self, handle: i32, folder: &str, key: &str, _app: &str) -> String {
            if handle != 77 {
                return String::new();
            }
            self.passwords
                .get(&(folder.to_string(), key.to_string()))
                .cloned()
                .unwrap_or_default()
        }

        #[zbus(name = "close")]
        fn close(&self, _handle: i32, _force: bool, _app: &str) -> i32 {
            self.close_calls.fetch_add(1, Ordering::SeqCst);
            0
        }
    }

    async fn spawn_p2p_kwallet(path: &'static str, mock: MockKWallet) -> (Connection, Connection) {
        let (server_sock, client_sock) = StdUnixStream::pair().expect("unix socket pair");
        let guid = Guid::generate();
        let server_fut = zbus::connection::Builder::unix_stream(server_sock)
            .server(guid)
            .p2p()
            .serve_at(path, mock)
            .build();
        let client_fut = zbus::connection::Builder::unix_stream(client_sock)
            .p2p()
            .build();
        tokio::try_join!(server_fut, client_fut).expect("p2p kwallet connect")
    }

    #[tokio::test]
    async fn kwallet6_reads_matching_password_and_closes_handle() {
        let open_calls = Arc::new(AtomicUsize::new(0));
        let close_calls = Arc::new(AtomicUsize::new(0));
        let mut passwords = HashMap::new();
        passwords.insert(
            (
                "Passwords".to_string(),
                "akonadi_imap_resource_0".to_string(),
            ),
            "super-secret-imap-pw".to_string(),
        );
        let mock = MockKWallet {
            wallet_name: "kdewallet".to_string(),
            is_open: true,
            passwords,
            open_calls: Arc::clone(&open_calls),
            close_calls: Arc::clone(&close_calls),
        };
        let (_server, client) = spawn_p2p_kwallet(KWALLET6_PATH, mock).await;

        let status = probe_kwallet_status_with_connection(&client, false).await;
        assert_eq!(
            status,
            KWalletStatus::Open {
                daemon: "kwalletd6",
                wallet: "kdewallet".to_string(),
            }
        );

        let spec = KWalletKeySpec {
            folders: vec!["imap".to_string(), "Passwords".to_string()],
            keys: vec![
                "akonadi_imap_resource_0rc".to_string(),
                "akonadi_imap_resource_0".to_string(),
            ],
        };
        let secret = read_password_with_connection(&client, false, &spec)
            .await
            .expect("kwallet read")
            .expect("password present");
        assert_eq!(secret.expose(), "super-secret-imap-pw");
        assert!(!format!("{secret:?}").contains("super-secret-imap-pw"));
        assert_eq!(open_calls.load(Ordering::SeqCst), 1);
        assert_eq!(close_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn kwallet_locked_never_calls_open_to_avoid_gui_modal() {
        let open_calls = Arc::new(AtomicUsize::new(0));
        let close_calls = Arc::new(AtomicUsize::new(0));
        let mock = MockKWallet {
            wallet_name: "kdewallet".to_string(),
            is_open: false,
            passwords: HashMap::new(),
            open_calls: Arc::clone(&open_calls),
            close_calls: Arc::clone(&close_calls),
        };
        let (_server, client) = spawn_p2p_kwallet(KWALLET6_PATH, mock).await;

        let status = probe_kwallet_status_with_connection(&client, false).await;
        assert_eq!(
            status,
            KWalletStatus::Locked {
                daemon: "kwalletd6",
                wallet: "kdewallet".to_string(),
            }
        );

        let spec = KWalletKeySpec {
            folders: vec!["imap".to_string()],
            keys: vec!["akonadi_imap_resource_0rc".to_string()],
        };
        let err = read_password_with_connection(&client, false, &spec)
            .await
            .expect_err("locked wallet must error");
        assert!(err.to_string().contains("locked"));
        assert_eq!(open_calls.load(Ordering::SeqCst), 0);
        assert_eq!(close_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn kwallet_falls_back_to_plasma5_when_kwalletd6_absent() {
        let mut passwords = HashMap::new();
        passwords.insert(
            ("imap".to_string(), "akonadi_imap_resource_0rc".to_string()),
            "plasma5-pw".to_string(),
        );
        let mock = MockKWallet {
            wallet_name: "kdewallet".to_string(),
            is_open: true,
            passwords,
            open_calls: Arc::new(AtomicUsize::new(0)),
            close_calls: Arc::new(AtomicUsize::new(0)),
        };
        let (_server, client) = spawn_p2p_kwallet(KWALLET5_PATH, mock).await;

        let status = probe_kwallet_status_with_connection(&client, false).await;
        assert_eq!(
            status,
            KWalletStatus::Open {
                daemon: "kwalletd5",
                wallet: "kdewallet".to_string(),
            }
        );
        let spec = KWalletKeySpec {
            folders: vec!["imap".to_string()],
            keys: vec!["akonadi_imap_resource_0rc".to_string()],
        };
        let secret = read_password_with_connection(&client, false, &spec)
            .await
            .expect("plasma5 read")
            .expect("password present");
        assert_eq!(secret.expose(), "plasma5-pw");
    }

    struct MockFailingKWallet {
        wallet_name: String,
        handle: i32,
        fail_reads: bool,
        read_calls: Arc<AtomicUsize>,
        close_calls: Arc<AtomicUsize>,
    }

    #[zbus::interface(name = "org.kde.KWallet")]
    impl MockFailingKWallet {
        #[zbus(name = "networkWallet")]
        fn network_wallet(&self) -> String {
            self.wallet_name.clone()
        }

        #[zbus(name = "isOpen")]
        fn is_open(&self, wallet: &str) -> bool {
            wallet == self.wallet_name
        }

        #[zbus(name = "open")]
        fn open(&self, _wallet: &str, _wid: i64, _app: &str) -> i32 {
            self.handle
        }

        #[zbus(name = "readPassword")]
        fn read_password(
            &self,
            _handle: i32,
            _folder: &str,
            _key: &str,
            _app: &str,
        ) -> zbus::fdo::Result<String> {
            self.read_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_reads {
                Err(zbus::fdo::Error::Failed("kwalletd read failed".to_string()))
            } else {
                Ok(String::new())
            }
        }

        #[zbus(name = "close")]
        fn close(&self, _handle: i32, _force: bool, _app: &str) -> i32 {
            self.close_calls.fetch_add(1, Ordering::SeqCst);
            0
        }
    }

    async fn spawn_p2p_failing_kwallet(mock: MockFailingKWallet) -> (Connection, Connection) {
        let (server_sock, client_sock) = StdUnixStream::pair().expect("unix socket pair");
        let guid = Guid::generate();
        let server_fut = zbus::connection::Builder::unix_stream(server_sock)
            .server(guid)
            .p2p()
            .serve_at(KWALLET6_PATH, mock)
            .build();
        let client_fut = zbus::connection::Builder::unix_stream(client_sock)
            .p2p()
            .build();
        tokio::try_join!(server_fut, client_fut).expect("p2p failing kwallet connect")
    }

    #[tokio::test]
    async fn kwallet_read_password_error_fails_fast_and_closes_handle() {
        let read_calls = Arc::new(AtomicUsize::new(0));
        let close_calls = Arc::new(AtomicUsize::new(0));
        let mock = MockFailingKWallet {
            wallet_name: "kdewallet".to_string(),
            handle: 77,
            fail_reads: true,
            read_calls: Arc::clone(&read_calls),
            close_calls: Arc::clone(&close_calls),
        };
        let (_server, client) = spawn_p2p_failing_kwallet(mock).await;

        let spec = KWalletKeySpec {
            folders: vec!["akonadi_davgroupware_resource".into(), "Passwords".into()],
            keys: (0..10).map(|i| format!("key-{i}")).collect(),
        };
        let err = read_password_with_connection(&client, false, &spec)
            .await
            .expect_err("D-Bus readPassword error must propagate instead of returning Ok(None)");
        assert!(err.to_string().contains("readPassword failed"));
        assert_eq!(read_calls.load(Ordering::SeqCst), 1);
        assert_eq!(close_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn kwallet_lookup_caps_excessive_folders_and_keys() {
        let read_calls = Arc::new(AtomicUsize::new(0));
        let close_calls = Arc::new(AtomicUsize::new(0));
        let mock = MockFailingKWallet {
            wallet_name: "kdewallet".to_string(),
            handle: 77,
            fail_reads: false,
            read_calls: Arc::clone(&read_calls),
            close_calls: Arc::clone(&close_calls),
        };
        let (_server, client) = spawn_p2p_failing_kwallet(mock).await;

        let spec = KWalletKeySpec {
            folders: (0..12).map(|i| format!("folder-{i}")).collect(),
            keys: (0..50).map(|i| format!("key-{i}")).collect(),
        };
        let found = read_password_with_connection(&client, false, &spec)
            .await
            .expect("empty reads succeed with None");
        assert!(found.is_none());
        assert_eq!(
            read_calls.load(Ordering::SeqCst),
            MAX_KWALLET_FOLDERS * MAX_KWALLET_KEYS
        );
        assert_eq!(close_calls.load(Ordering::SeqCst), 1);
    }

    struct MockSignonService2Arg {
        session_path: String,
    }

    #[zbus::interface(name = "com.google.code.AccountsSSO.SingleSignOn.AuthService")]
    impl MockSignonService2Arg {
        #[zbus(name = "getAuthSessionObjectPath")]
        fn get_auth_session_object_path(&self, _id: u32, _method: &str) -> OwnedObjectPath {
            OwnedObjectPath::try_from(self.session_path.as_str()).expect("valid path")
        }
    }

    struct MockSignonService3Arg {
        session_path: String,
    }

    #[zbus::interface(name = "com.google.code.AccountsSSO.SingleSignOn.AuthService")]
    impl MockSignonService3Arg {
        #[zbus(name = "getAuthSessionObjectPath")]
        fn get_auth_session_object_path(
            &self,
            _id: u32,
            _method: &str,
            _app_ctx: &str,
        ) -> OwnedObjectPath {
            OwnedObjectPath::try_from(self.session_path.as_str()).expect("valid path")
        }
    }

    struct MockSignonSession {
        reply_key: String,
        reply_val: String,
        saw_no_ui: Arc<AtomicUsize>,
    }

    #[zbus::interface(name = "com.google.code.AccountsSSO.SingleSignOn.AuthSession")]
    impl MockSignonSession {
        #[zbus(name = "process")]
        fn process(
            &self,
            session_data: HashMap<String, OwnedVariant>,
            _mechanism: &str,
        ) -> HashMap<String, OwnedVariant> {
            if let Some(policy) = session_data.get("UiPolicy")
                && u32::try_from(policy).ok() == Some(SIGNON_NO_UI_POLICY)
            {
                self.saw_no_ui.fetch_add(1, Ordering::SeqCst);
            }
            let mut out = HashMap::new();
            if !self.reply_key.is_empty() {
                out.insert(
                    self.reply_key.clone(),
                    OwnedVariant::try_from(Variant::from(self.reply_val.as_str()))
                        .expect("owned str"),
                );
            }
            out
        }
    }

    #[tokio::test]
    async fn signon_oauth2_enforces_no_ui_policy_and_returns_bearer_token() {
        let saw_no_ui = Arc::new(AtomicUsize::new(0));
        let (server_sock, client_sock) = StdUnixStream::pair().expect("unix pair");
        let guid = Guid::generate();
        let session_path = "/com/google/code/AccountsSSO/SingleSignOn/Session1";
        let server_fut = zbus::connection::Builder::unix_stream(server_sock)
            .server(guid)
            .p2p()
            .serve_at(
                SIGNON_PATH,
                MockSignonService2Arg {
                    session_path: session_path.to_string(),
                },
            )
            .serve_at(
                session_path,
                MockSignonSession {
                    reply_key: "AccessToken".to_string(),
                    reply_val: "ya29.mock-access-token".to_string(),
                    saw_no_ui: Arc::clone(&saw_no_ui),
                },
            )
            .build();
        let client_fut = zbus::connection::Builder::unix_stream(client_sock)
            .p2p()
            .build();
        let (_server, client) = tokio::try_join!(server_fut, client_fut).expect("p2p signon");

        let mut oauth_params = BTreeMap::new();
        oauth_params.insert("ClientId".to_string(), "cid-123".to_string());
        // Must never override `SIGNON_NO_UI_POLICY`.
        oauth_params.insert("UiPolicy".to_string(), "0".to_string());
        let spec = SignonSpec {
            credentials_id: 42,
            method: "oauth2".to_string(),
            mechanism: "web_server".to_string(),
            oauth_params,
        };
        let auth = fetch_signon_auth_with_connection(&client, false, &spec, "alice@gmail.com")
            .await
            .expect("signon oauth2");
        assert_eq!(saw_no_ui.load(Ordering::SeqCst), 1);
        match auth {
            AuthMethod::OAuth2Bearer {
                username,
                access_token,
            } => {
                assert_eq!(username, "alice@gmail.com");
                assert_eq!(access_token.expose(), "ya29.mock-access-token");
                assert!(!format!("{access_token:?}").contains("ya29.mock-access-token"));
            }
            other @ AuthMethod::Password { .. } => {
                panic!("expected OAuth2Bearer, got {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn signon_falls_back_to_3arg_session_and_supports_password_auth() {
        let saw_no_ui = Arc::new(AtomicUsize::new(0));
        let (server_sock, client_sock) = StdUnixStream::pair().expect("unix pair");
        let guid = Guid::generate();
        let session_path = "/com/google/code/AccountsSSO/SingleSignOn/Session2";
        let server_fut = zbus::connection::Builder::unix_stream(server_sock)
            .server(guid)
            .p2p()
            .serve_at(
                SIGNON_PATH,
                MockSignonService3Arg {
                    session_path: session_path.to_string(),
                },
            )
            .serve_at(
                session_path,
                MockSignonSession {
                    reply_key: "Secret".to_string(),
                    reply_val: "nextcloud-app-pw".to_string(),
                    saw_no_ui: Arc::clone(&saw_no_ui),
                },
            )
            .build();
        let client_fut = zbus::connection::Builder::unix_stream(client_sock)
            .p2p()
            .build();
        let (_server, client) = tokio::try_join!(server_fut, client_fut).expect("p2p signon 3arg");

        let spec = SignonSpec {
            credentials_id: 99,
            method: "password".to_string(),
            mechanism: "password".to_string(),
            oauth_params: BTreeMap::new(),
        };
        let auth = fetch_signon_auth_with_connection(&client, false, &spec, "alice")
            .await
            .expect("signon password");
        assert_eq!(saw_no_ui.load(Ordering::SeqCst), 1);
        match auth {
            AuthMethod::Password { username, password } => {
                assert_eq!(username, "alice");
                assert_eq!(password.expose(), "nextcloud-app-pw");
            }
            other @ AuthMethod::OAuth2Bearer { .. } => {
                panic!("expected Password, got {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn signon_missing_access_token_fails_closed() {
        let saw_no_ui = Arc::new(AtomicUsize::new(0));
        let (server_sock, client_sock) = StdUnixStream::pair().expect("unix pair");
        let guid = Guid::generate();
        let session_path = "/com/google/code/AccountsSSO/SingleSignOn/Session3";
        let server_fut = zbus::connection::Builder::unix_stream(server_sock)
            .server(guid)
            .p2p()
            .serve_at(
                SIGNON_PATH,
                MockSignonService2Arg {
                    session_path: session_path.to_string(),
                },
            )
            .serve_at(
                session_path,
                MockSignonSession {
                    reply_key: String::new(),
                    reply_val: String::new(),
                    saw_no_ui: Arc::clone(&saw_no_ui),
                },
            )
            .build();
        let client_fut = zbus::connection::Builder::unix_stream(client_sock)
            .p2p()
            .build();
        let (_server, client) = tokio::try_join!(server_fut, client_fut).expect("p2p signon");

        let spec = SignonSpec {
            credentials_id: 55,
            method: "oauth2".to_string(),
            mechanism: "web_server".to_string(),
            oauth_params: BTreeMap::new(),
        };
        let err = fetch_signon_auth_with_connection(&client, false, &spec, "alice@gmail.com")
            .await
            .expect_err("missing AccessToken must fail closed");
        assert!(err.to_string().contains("AccessToken"));
        assert_eq!(saw_no_ui.load(Ordering::SeqCst), 1);
    }
}
