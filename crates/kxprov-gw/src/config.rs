use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use kxprov_api::{DAEMON_SOCKET, GATEWAY_WEB_SERVE_SOCKET, TOKENS_JSON};

use crate::secret_file::resolve_secret_path;
use kxprov_web::{WEB_SESSION_ABSOLUTE_SECS, WEB_SESSION_IDLE_SECS};
use serde::Deserialize;

/// Rejects unspecified addresses (`0.0.0.0` / `::`). Used in unit tests for the error text.
pub(crate) fn ensure_not_unspecified_site(field: &str, ip: IpAddr) -> anyhow::Result<()> {
    if ip.is_unspecified() {
        anyhow::bail!(
            "{field} cannot be 0.0.0.0 or :: (unspecified address); \
             use an explicit site or loopback IP"
        );
    }
    Ok(())
}

fn apply_unspecified_site_policy(field: &str, ip: IpAddr) -> anyhow::Result<()> {
    #[cfg(not(test))]
    {
        ensure_not_unspecified_site(field, ip)?;
    }
    #[cfg(test)]
    {
        let _ = (field, ip);
    }
    Ok(())
}

fn validate_bind_override(bind: &str) -> anyhow::Result<()> {
    let addr: SocketAddr = bind
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid bind address {bind:?} (expected IP:port)"))?;
    apply_unspecified_site_policy("bind", addr.ip())
}

/// MCP listeners must bind loopback only (v2.12).
pub fn ensure_mcp_loopback_bind(field: &str, bind: &str) -> anyhow::Result<()> {
    let addr: SocketAddr = bind
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid {field} address {bind:?} (expected IP:port)"))?;
    if !addr.ip().is_loopback() {
        anyhow::bail!("{field} must use a loopback address (got {bind})");
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct WebListenerSettings {
    /// When true, login rate limits use the first `X-Forwarded-For` hop (Tailscale Serve).
    pub trust_x_forwarded_for: bool,
    /// SO_PEERCRED uid required to trust XFF on the Serve Unix socket (default root / `0`).
    pub serve_peer_uid: Option<u32>,
    /// When non-empty, overrides global `allowed_hosts` for this listener only.
    pub allowed_hosts: Vec<String>,
    /// When non-empty, overrides global `allowed_origins` for this listener only.
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// When set (CLI `--bind` or config `bind`), replaces the §5a LAN+loopback bind list.
    pub bind: Option<String>,
    /// Site LAN address from config `lan_ip` or `KXPROV_LAN_IP`. When unset, HTTPS listens on loopback only.
    pub lan_ip: Option<IpAddr>,
    pub web_https_port: u16,
    /// Unix socket for Tailscale Serve (`tailscale serve … unix:…`).
    pub web_serve_socket: PathBuf,
    /// Group on the Serve socket (mode 0660); gateway runs as `kxprov-gw` (see systemd unit).
    pub serve_socket_group: Option<String>,
    pub mcp_tailnet_bind: String,
    pub mcp_tokens_path: PathBuf,
    pub daemon_tokens_path: PathBuf,
    pub gateway_bearer_path: PathBuf,
    pub admin_password_path: PathBuf,
    pub daemon_socket_path: PathBuf,
    pub tls_cert_path: PathBuf,
    pub tls_key_path: PathBuf,
    /// Idle timeout for web admin sessions (inactivity).
    pub session_ttl_secs: u64,
    /// Maximum web session lifetime from login.
    pub session_absolute_secs: u64,
    pub rate_limit_per_minute: u32,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    /// Tailscale Serve hostname (e.g. `mybox.tailnet.ts.net`) when exposed via Serve.
    pub serve_hostname: Option<String>,
    pub web_tailnet: WebListenerSettings,
    pub web_https: WebListenerSettings,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind: None,
            lan_ip: None,
            web_https_port: 443,
            web_serve_socket: GATEWAY_WEB_SERVE_SOCKET.into(),
            serve_socket_group: Some("kxprov-gw".into()),
            mcp_tailnet_bind: "127.0.0.1:8081".into(),
            mcp_tokens_path: "/etc/kx-provision/secrets/mcp-tokens.toml".into(),
            daemon_tokens_path: TOKENS_JSON.into(),
            gateway_bearer_path: "/etc/kx-provision/secrets/gateway-daemon.bearer".into(),
            admin_password_path: kxprov_api::ADMIN_PASSWORD_HASH.into(),
            daemon_socket_path: DAEMON_SOCKET.into(),
            tls_cert_path: "/etc/kx-provision/tls/lan.crt".into(),
            tls_key_path: "/etc/kx-provision/tls/lan.key".into(),
            session_ttl_secs: WEB_SESSION_IDLE_SECS,
            session_absolute_secs: WEB_SESSION_ABSOLUTE_SECS,
            rate_limit_per_minute: 120,
            allowed_hosts: vec![],
            allowed_origins: vec![],
            serve_hostname: None,
            web_tailnet: WebListenerSettings::default(),
            web_https: WebListenerSettings::default(),
        }
    }
}

impl GatewayConfig {
    /// Legacy union of all listener hosts (MCP host list). Prefer per-listener helpers for web.
    pub fn effective_allowed_hosts(&self) -> Vec<String> {
        if !self.allowed_hosts.is_empty() {
            return self.allowed_hosts.clone();
        }
        let mut out = self.effective_web_tailnet_hosts();
        out.extend(self.effective_web_https_hosts());
        out.extend(self.derived_mcp_hosts());
        out.sort();
        out.dedup();
        out
    }

    pub fn effective_allowed_origins(&self) -> Vec<String> {
        if !self.allowed_origins.is_empty() {
            return self.allowed_origins.clone();
        }
        let mut out = self.effective_web_tailnet_origins();
        out.extend(self.effective_web_https_origins());
        out.sort();
        out.dedup();
        out
    }

    pub fn effective_web_tailnet_hosts(&self) -> Vec<String> {
        self.effective_listener_hosts(&self.web_tailnet.allowed_hosts, || {
            self.derived_web_tailnet_hosts()
        })
    }

    pub fn effective_web_tailnet_origins(&self) -> Vec<String> {
        self.effective_listener_origins(&self.web_tailnet.allowed_origins, || {
            self.derived_web_tailnet_origins()
        })
    }

    pub fn effective_web_https_hosts(&self) -> Vec<String> {
        self.effective_listener_hosts(&self.web_https.allowed_hosts, || {
            self.derived_web_https_hosts()
        })
    }

    pub fn effective_web_https_origins(&self) -> Vec<String> {
        self.effective_listener_origins(&self.web_https.allowed_origins, || {
            self.derived_web_https_origins()
        })
    }

    fn effective_listener_hosts(
        &self,
        listener: &[String],
        derive: impl FnOnce() -> Vec<String>,
    ) -> Vec<String> {
        if !listener.is_empty() {
            return listener.to_vec();
        }
        if !self.allowed_hosts.is_empty() {
            return self.allowed_hosts.clone();
        }
        derive()
    }

    fn effective_listener_origins(
        &self,
        listener: &[String],
        derive: impl FnOnce() -> Vec<String>,
    ) -> Vec<String> {
        if !listener.is_empty() {
            return listener.to_vec();
        }
        if !self.allowed_origins.is_empty() {
            return self.allowed_origins.clone();
        }
        derive()
    }

    fn derived_mcp_hosts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(addr) = self.mcp_tailnet_bind.parse::<SocketAddr>() {
            push_http_listener_hosts(&mut out, addr.port(), &["localhost", "127.0.0.1"]);
        }
        out
    }

    fn derived_web_tailnet_hosts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(ref name) = self.serve_hostname {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                push_http_listener_hosts(&mut out, 80, &[trimmed]);
                return out;
            }
        }
        push_http_listener_hosts(&mut out, 80, &["localhost", "127.0.0.1"]);
        out
    }

    fn derived_web_tailnet_origins(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(ref name) = self.serve_hostname {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                push_http_listener_origins(&mut out, 80, &[trimmed]);
                return out;
            }
        }
        push_http_listener_origins(&mut out, 80, &["localhost", "127.0.0.1"]);
        out
    }

    fn derived_web_https_hosts(&self) -> Vec<String> {
        let mut out = Vec::new();
        for bind in self.web_lan_bind_addresses() {
            let Ok(addr) = bind.parse::<SocketAddr>() else {
                continue;
            };
            push_https_listener_hosts(&mut out, addr.port(), &["localhost", "127.0.0.1"]);
            if let Some(lan) = self.lan_ip {
                let ip = lan.to_string();
                push_https_listener_hosts(&mut out, addr.port(), &[ip.as_str()]);
            }
        }
        if let Some(ref name) = self.serve_hostname {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                // Tailscale Serve presents the site on HTTPS :443 regardless of local bind port.
                push_https_listener_hosts(&mut out, 443, &[trimmed]);
            }
        }
        out
    }

    fn derived_web_https_origins(&self) -> Vec<String> {
        let mut out = Vec::new();
        for bind in self.web_lan_bind_addresses() {
            let Ok(addr) = bind.parse::<SocketAddr>() else {
                continue;
            };
            push_https_listener_origins(&mut out, addr.port(), &["localhost", "127.0.0.1"]);
            if let Some(lan) = self.lan_ip {
                let ip = lan.to_string();
                push_https_listener_origins(&mut out, addr.port(), &[ip.as_str()]);
            }
        }
        if let Some(ref name) = self.serve_hostname {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                push_https_listener_origins(&mut out, 443, &[trimmed]);
            }
        }
        out
    }

    /// HTTPS listen addresses (§5a): loopback always; site LAN only when `lan_ip` is configured.
    pub fn web_lan_bind_addresses(&self) -> Vec<String> {
        if let Some(ref single) = self.bind {
            return vec![single.clone()];
        }
        let port = self.web_https_port;
        let loopback = format!("127.0.0.1:{port}");
        match self.lan_ip {
            None => vec![loopback],
            Some(ip) if ip.is_loopback() => vec![loopback],
            Some(ip) => vec![loopback, format!("{ip}:{port}")],
        }
    }

    pub fn warn_if_insecure_bind(&self) {
        let mut addrs: Vec<String> = vec![self.mcp_tailnet_bind.clone()];
        addrs.extend(self.web_lan_bind_addresses());
        for raw in addrs {
            if let Ok(addr) = raw.parse::<std::net::SocketAddr>() {
                if addr.ip().is_unspecified() {
                    tracing::warn!(
                        %addr,
                        "SECURITY: configured bind address listens on all interfaces"
                    );
                }
            }
        }
    }

    /// Rejects `lan_ip` and `bind` / `--bind` when they use unspecified addresses (non-test builds).
    pub fn validate_site_bind_settings(&self) -> anyhow::Result<()> {
        if let Some(ip) = self.lan_ip {
            apply_unspecified_site_policy("lan_ip", ip)?;
        }
        if let Some(ref bind) = self.bind {
            validate_bind_override(bind)?;
        }
        Ok(())
    }

    pub fn warn_if_lan_ip_unset(&self) {
        if self.bind.is_some() || self.lan_ip.is_some() {
            return;
        }
        tracing::warn!(
            "lan_ip is not set (use config lan_ip or KXPROV_LAN_IP); \
             web HTTPS will listen on loopback ({}) only",
            self.web_lan_bind_addresses()
                .first()
                .map(String::as_str)
                .unwrap_or("127.0.0.1:443")
        );
    }

    pub fn from_env_and_args() -> anyhow::Result<Self> {
        let mut config = Self::default();
        if let Ok(path) = std::env::var("KXPROV_CONFIG") {
            config
                .merge_file(Path::new(&path))
                .map_err(|e| anyhow::anyhow!("failed to load KXPROV_CONFIG from {path}: {e}"))?;
        }
        if let Ok(bind) = std::env::var("KXPROV_BIND") {
            validate_bind_override(&bind)?;
            config.bind = Some(bind);
        }
        if let Ok(lan) = std::env::var("KXPROV_LAN_IP") {
            let trimmed = lan.trim();
            if !trimmed.is_empty() {
                let ip: IpAddr = trimmed
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid KXPROV_LAN_IP: {lan}"))?;
                apply_unspecified_site_policy("lan_ip", ip)?;
                config.lan_ip = Some(ip);
            }
        }
        if let Some(ref bind) = config.bind {
            validate_bind_override(bind)?;
        }
        if let Ok(path) = std::env::var("KXPROV_MCP_TOKENS") {
            config.mcp_tokens_path = path.into();
        }
        if let Ok(path) = std::env::var("KXPROV_DAEMON_TOKENS") {
            config.daemon_tokens_path = path.into();
        }
        if let Ok(path) = std::env::var("KXPROV_GATEWAY_BEARER") {
            config.gateway_bearer_path = path.into();
        }
        if let Ok(path) = std::env::var("KXPROV_DAEMON_SOCKET") {
            config.daemon_socket_path = path.into();
        }
        if let Ok(host) = std::env::var("KXPROV_SERVE_HOSTNAME") {
            let trimmed = host.trim();
            if !trimmed.is_empty() {
                config.serve_hostname = Some(trimmed.to_string());
            }
        }
        config.apply_cli(std::env::args().skip(1))?;
        config.validate_site_bind_settings()?;
        config.validate_mcp_loopback_binds()?;
        config.validate_web_xff_trust()?;
        config.resolve_secret_paths();
        Ok(config)
    }

    /// Apply `$CREDENTIALS_DIRECTORY` overrides for secret-bearing paths (systemd `LoadCredential=`).
    ///
    /// The hash of the web login password is not among them. A credential is a copy made
    /// when the unit starts, and that file is read where it is on every login
    /// ([`crate::auth::AdminPassword`]), so that a changed password needs no restart.
    pub fn resolve_secret_paths(&mut self) {
        self.mcp_tokens_path = resolve_secret_path(&self.mcp_tokens_path);
        self.gateway_bearer_path = resolve_secret_path(&self.gateway_bearer_path);
        self.tls_key_path = resolve_secret_path(&self.tls_key_path);
    }

    /// TCP listeners must not trust XFF; Serve Unix socket may when peer uid matches.
    pub fn validate_web_xff_trust(&self) -> anyhow::Result<()> {
        if self.web_https.trust_x_forwarded_for {
            anyhow::bail!(
                "web_https.trust_x_forwarded_for must remain false; \
                 enable trust_x_forwarded_for only on [web_tailnet] (Tailscale Serve Unix HTTP)"
            );
        }
        let uid = self.web_tailnet.serve_peer_uid.ok_or_else(|| {
            anyhow::anyhow!(
                "web_tailnet.serve_peer_uid is required for the Serve Unix listener (SO_PEERCRED trust)"
            )
        })?;
        if uid == u32::MAX {
            anyhow::bail!("web_tailnet.serve_peer_uid cannot be 4294967295 (invalid peer uid)");
        }
        Ok(())
    }

    /// Serve-fronted Unix HTTP: trust XFF only when SO_PEERCRED matches [`WebListenerSettings::serve_peer_uid`].
    pub fn tailnet_serve_trust(&self) -> crate::serve_peer::ServeTrustConfig {
        crate::serve_peer::ServeTrustConfig {
            trust_x_forwarded_for: self.web_tailnet.trust_x_forwarded_for,
            expected_peer_uid: self
                .web_tailnet
                .serve_peer_uid
                .expect("validate_web_xff_trust"),
        }
    }

    pub fn validate_mcp_loopback_binds(&self) -> anyhow::Result<()> {
        ensure_mcp_loopback_bind("mcp_tailnet_bind", &self.mcp_tailnet_bind)?;
        Ok(())
    }

    fn merge_file(&mut self, path: &Path) -> anyhow::Result<()> {
        let text = std::fs::read_to_string(path)?;
        let file: FileConfig = toml::from_str(&text)?;
        if let Some(bind) = file.bind {
            validate_bind_override(&bind)?;
            self.bind = Some(bind);
        }
        if let Some(v) = file.lan_ip {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                let ip: IpAddr = trimmed
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid lan_ip in config"))?;
                apply_unspecified_site_policy("lan_ip", ip)?;
                self.lan_ip = Some(ip);
            }
        }
        if let Some(ref bind) = self.bind {
            validate_bind_override(bind)?;
        }
        if let Some(v) = file.web_https_port {
            self.web_https_port = v;
        }
        if let Some(v) = file.web_serve_socket {
            self.web_serve_socket = v.into();
        }
        if let Some(v) = file.serve_socket_group {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                self.serve_socket_group = None;
            } else {
                self.serve_socket_group = Some(trimmed.to_string());
            }
        }
        if let Some(v) = file.mcp_tokens_path {
            self.mcp_tokens_path = v.into();
        }
        if let Some(v) = file.daemon_tokens_path {
            self.daemon_tokens_path = v.into();
        }
        if let Some(v) = file.gateway_bearer_path {
            self.gateway_bearer_path = v.into();
        }
        if let Some(v) = file.mcp_tailnet_bind {
            self.mcp_tailnet_bind = v;
        }
        if let Some(v) = file.tls_cert_path {
            self.tls_cert_path = v.into();
        }
        if let Some(v) = file.tls_key_path {
            self.tls_key_path = v.into();
        }
        if let Some(v) = file.admin_password_path {
            self.admin_password_path = v.into();
        }
        if let Some(v) = file.daemon_socket_path {
            self.daemon_socket_path = v.into();
        }
        if let Some(v) = file.serve_hostname {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                self.serve_hostname = Some(trimmed.to_string());
            }
        }
        if let Some(v) = file.web_tailnet {
            merge_listener_settings(&mut self.web_tailnet, v);
        }
        if let Some(v) = file.web_https {
            merge_listener_settings(&mut self.web_https, v);
        }
        Ok(())
    }

    fn apply_cli(&mut self, args: impl IntoIterator<Item = String>) -> anyhow::Result<()> {
        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--bind" => {
                    if let Some(v) = iter.next() {
                        validate_bind_override(&v)?;
                        self.bind = Some(v);
                    }
                }
                "--config" => {
                    if let Some(path) = iter.next() {
                        self.merge_file(Path::new(&path))?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct ListenerFileConfig {
    trust_x_forwarded_for: Option<bool>,
    serve_peer_uid: Option<u32>,
    allowed_hosts: Option<Vec<String>>,
    allowed_origins: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct FileConfig {
    bind: Option<String>,
    lan_ip: Option<String>,
    web_https_port: Option<u16>,
    web_serve_socket: Option<String>,
    serve_socket_group: Option<String>,
    mcp_tailnet_bind: Option<String>,
    mcp_tokens_path: Option<String>,
    daemon_tokens_path: Option<String>,
    gateway_bearer_path: Option<String>,
    tls_cert_path: Option<String>,
    tls_key_path: Option<String>,
    admin_password_path: Option<String>,
    daemon_socket_path: Option<String>,
    serve_hostname: Option<String>,
    web_tailnet: Option<ListenerFileConfig>,
    web_https: Option<ListenerFileConfig>,
}

fn merge_listener_settings(dst: &mut WebListenerSettings, file: ListenerFileConfig) {
    if let Some(v) = file.trust_x_forwarded_for {
        dst.trust_x_forwarded_for = v;
    }
    if let Some(v) = file.serve_peer_uid {
        dst.serve_peer_uid = Some(v);
    }
    if let Some(v) = file.allowed_hosts {
        dst.allowed_hosts = v;
    }
    if let Some(v) = file.allowed_origins {
        dst.allowed_origins = v;
    }
}

fn push_http_listener_hosts(out: &mut Vec<String>, port: u16, hosts: &[&str]) {
    for host in hosts {
        out.push(format!("{host}:{port}"));
    }
}

fn push_https_listener_hosts(out: &mut Vec<String>, port: u16, hosts: &[&str]) {
    for host in hosts {
        if port == 443 {
            out.push(host.to_string());
            out.push(format!("{host}:443"));
        } else {
            out.push(format!("{host}:{port}"));
        }
    }
}

fn push_http_listener_origins(out: &mut Vec<String>, port: u16, hosts: &[&str]) {
    for host in hosts {
        out.push(format!("http://{host}:{port}"));
    }
}

fn push_https_listener_origins(out: &mut Vec<String>, port: u16, hosts: &[&str]) {
    for host in hosts {
        if port == 443 {
            out.push(format!("https://{host}"));
            out.push(format!("https://{host}:443"));
        } else {
            out.push(format!("https://{host}:{port}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_login_hash_is_by_default_the_file_the_daemon_checks_a_step_up_against() {
        assert_eq!(
            GatewayConfig::default().admin_password_path,
            std::path::Path::new(kxprov_api::ADMIN_PASSWORD_HASH)
        );
    }

    #[test]
    fn without_lan_ip_https_is_loopback_only_not_wildcard() {
        let cfg = GatewayConfig::default();
        let addrs = cfg.web_lan_bind_addresses();
        assert_eq!(addrs, vec!["127.0.0.1:443".to_string()]);
        assert!(!addrs.iter().any(|a| a.starts_with("0.0.0.0:")));
    }

    #[test]
    fn configured_lan_ip_adds_loopback_and_site_address() {
        let cfg = GatewayConfig {
            lan_ip: Some("10.20.30.40".parse().unwrap()),
            ..Default::default()
        };
        let addrs = cfg.web_lan_bind_addresses();
        assert_eq!(
            addrs,
            vec!["127.0.0.1:443".to_string(), "10.20.30.40:443".to_string()]
        );
    }

    #[test]
    fn mcp_tailnet_bind_rejects_non_loopback() {
        let err = ensure_mcp_loopback_bind("mcp_tailnet_bind", "0.0.0.0:8081").unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err}");
        let err = ensure_mcp_loopback_bind("mcp_tailnet_bind", "192.168.1.1:8081").unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err}");
    }

    #[test]
    fn mcp_tailnet_bind_accepts_loopback() {
        ensure_mcp_loopback_bind("mcp_tailnet_bind", "127.0.0.1:8081").unwrap();
    }

    #[test]
    fn default_gateway_config_passes_mcp_loopback_validation() {
        GatewayConfig::default()
            .validate_mcp_loopback_binds()
            .unwrap();
    }

    #[test]
    fn serve_unix_listener_requires_explicit_serve_peer_uid() {
        let err = GatewayConfig::default()
            .validate_web_xff_trust()
            .unwrap_err();
        assert!(err.to_string().contains("serve_peer_uid"), "{err}");
    }

    #[test]
    fn web_https_xff_trust_is_rejected_at_startup() {
        let err = GatewayConfig {
            web_https: WebListenerSettings {
                trust_x_forwarded_for: true,
                ..Default::default()
            },
            ..Default::default()
        }
        .validate_web_xff_trust()
        .unwrap_err();
        assert!(err.to_string().contains("web_https"), "{err}");
    }

    #[test]
    fn cli_bind_overrides_lan_list() {
        let mut cfg = GatewayConfig::default();
        cfg.apply_cli(["--bind".into(), "127.0.0.1:8443".into()])
            .unwrap();
        assert_eq!(
            cfg.web_lan_bind_addresses(),
            vec!["127.0.0.1:8443".to_string()]
        );
    }

    #[test]
    fn file_lan_ip_is_applied() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gw.toml");
        std::fs::write(&path, "lan_ip = \"10.0.0.5\"\n").unwrap();
        let mut cfg = GatewayConfig::default();
        cfg.merge_file(&path).unwrap();
        assert_eq!(cfg.lan_ip, Some("10.0.0.5".parse().unwrap()));
        assert!(cfg
            .web_lan_bind_addresses()
            .contains(&"10.0.0.5:443".to_string()));
    }

    #[test]
    fn file_bind_key_is_applied() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gw.toml");
        std::fs::write(&path, "bind = \"127.0.0.1:9443\"\n").unwrap();
        let mut cfg = GatewayConfig::default();
        cfg.merge_file(&path).unwrap();
        assert_eq!(
            cfg.web_lan_bind_addresses(),
            vec!["127.0.0.1:9443".to_string()]
        );
    }

    #[test]
    fn default_allowlist_uses_explicit_listener_ports() {
        let cfg = GatewayConfig::default();
        let hosts = cfg.effective_allowed_hosts();
        assert!(hosts.contains(&"localhost:80".to_string()));
        assert!(hosts.contains(&"127.0.0.1:80".to_string()));
        assert!(hosts.contains(&"127.0.0.1".to_string()));
        assert!(hosts.contains(&"127.0.0.1:443".to_string()));
        let origins = cfg.effective_allowed_origins();
        assert!(origins.contains(&"http://localhost:80".to_string()));
        assert!(origins.contains(&"https://127.0.0.1".to_string()));
    }

    #[test]
    fn derived_allowlist_includes_lan_ip_and_serve_hostname() {
        let cfg = GatewayConfig {
            lan_ip: Some("10.0.0.5".parse().unwrap()),
            serve_hostname: Some("gw.example.ts.net".into()),
            ..Default::default()
        };
        let hosts = cfg.effective_web_https_hosts();
        assert!(hosts.contains(&"10.0.0.5".to_string()));
        assert!(hosts.contains(&"gw.example.ts.net".to_string()));
        let origins = cfg.effective_web_https_origins();
        assert!(origins.contains(&"https://10.0.0.5".to_string()));
        assert!(origins.contains(&"https://gw.example.ts.net".to_string()));
    }

    #[test]
    fn serve_hostname_in_tailnet_and_https_allowlists() {
        let cfg = GatewayConfig {
            serve_hostname: Some("gw.example.ts.net".into()),
            ..Default::default()
        };
        let tailnet = cfg.effective_web_tailnet_hosts();
        assert!(
            tailnet.contains(&"gw.example.ts.net:80".to_string()),
            "Tailscale Serve hostname must be allowed on tailnet listener: {tailnet:?}"
        );
    }

    #[test]
    fn serve_hostname_allowlist_uses_443_not_lan_bind_port() {
        let cfg = GatewayConfig {
            bind: Some("127.0.0.1:8443".into()),
            web_https_port: 8443,
            serve_hostname: Some("gw.example.ts.net".into()),
            ..Default::default()
        };
        let origins = cfg.effective_web_https_origins();
        assert!(origins.contains(&"https://gw.example.ts.net".to_string()));
        assert!(!origins
            .iter()
            .any(|o| o.contains("gw.example.ts.net") && o.contains(":8443")));
        let hosts = cfg.effective_web_https_hosts();
        assert!(hosts.contains(&"gw.example.ts.net".to_string()));
        assert!(hosts.contains(&"127.0.0.1:8443".to_string()));
    }

    #[test]
    fn listener_specific_host_allowlist_overrides_defaults() {
        let cfg = GatewayConfig {
            web_tailnet: WebListenerSettings {
                allowed_hosts: vec!["tail-only.example:8080".into()],
                allowed_origins: vec!["http://tail-only.example:8080".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            cfg.effective_web_tailnet_hosts(),
            vec!["tail-only.example:8080".to_string()]
        );
        assert!(cfg
            .effective_web_https_hosts()
            .contains(&"127.0.0.1:443".to_string()));
    }

    #[test]
    fn ensure_not_unspecified_site_rejects_wildcards() {
        for ip in ["0.0.0.0", "::"] {
            let ip: IpAddr = ip.parse().unwrap();
            let err = ensure_not_unspecified_site("lan_ip", ip).unwrap_err();
            assert!(err.to_string().contains("0.0.0.0 or ::"), "{err}");
        }
        ensure_not_unspecified_site("lan_ip", "10.0.0.1".parse().unwrap()).unwrap();
    }
}
