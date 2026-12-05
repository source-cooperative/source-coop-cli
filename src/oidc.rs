use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use tokio::net::TcpListener;
use url::Url;

#[derive(Debug)]
pub struct OidcEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
}

/// Fetch OIDC discovery document and extract endpoints.
pub async fn discover(issuer: &str, verbose: bool) -> Result<OidcEndpoints, String> {
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );

    if verbose {
        eprintln!("[verbose] GET {discovery_url}");
    }

    let resp = crate::api::http()
        .get(&discovery_url)
        .send()
        .await
        .map_err(|e| format!("Failed to fetch OIDC discovery document: {e}"))?;

    if verbose {
        eprintln!("[verbose] Response: {}", resp.status());
    }

    if !resp.status().is_success() {
        return Err(format!("OIDC discovery returned status {}", resp.status()));
    }

    let doc: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse OIDC discovery document: {e}"))?;

    let authorization_endpoint = doc["authorization_endpoint"]
        .as_str()
        .ok_or("Missing authorization_endpoint in discovery document")?
        .to_string();

    let token_endpoint = doc["token_endpoint"]
        .as_str()
        .ok_or("Missing token_endpoint in discovery document")?
        .to_string();

    if verbose {
        eprintln!("[verbose] Authorization endpoint: {authorization_endpoint}");
        eprintln!("[verbose] Token endpoint: {token_endpoint}");
    }

    Ok(OidcEndpoints {
        authorization_endpoint,
        token_endpoint,
    })
}

/// Tokens returned by the token endpoint. `refresh_token` is only issued when
/// the `offline_access` scope was granted. `access_token` is the one the
/// source.coop API takes; `expires_in` is its lifetime in seconds.
#[derive(Debug)]
pub struct Tokens {
    pub id_token: String,
    pub refresh_token: Option<String>,
    pub access_token: Option<String>,
    pub expires_in: Option<i64>,
    /// The refresh token's lifetime in seconds, from the providers that say
    /// (`refresh_token_expires_in`, or `refresh_expires_in`). Ory doesn't:
    /// its refresh tokens are opaque and their lifespan is server config.
    /// Zero, which some (Keycloak's offline tokens) send for "never", is None.
    pub refresh_expires_in: Option<i64>,
}

/// Run the browser-based OAuth2 Authorization Code flow with PKCE.
/// Opens the user's browser to the OIDC provider, waits for the callback,
/// and returns the issued tokens.
pub async fn login(
    endpoints: &OidcEndpoints,
    client_id: &str,
    scope: &str,
    audience: Option<&str>,
    port: u16,
    verbose: bool,
) -> Result<Tokens, String> {
    let pkce = generate_pkce();
    let state: String = URL_SAFE_NO_PAD.encode(rand::thread_rng().gen::<[u8; 16]>());

    // Bind local callback server
    let listener = TcpListener::bind(format!("127.0.0.1:{port}"))
        .await
        .map_err(|e| format!("Failed to bind local server: {e}"))?;

    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to get local address: {e}"))?;
    let redirect_uri = format!("http://127.0.0.1:{}/callback", local_addr.port());

    if verbose {
        eprintln!("[verbose] Callback server listening on {local_addr}");
        eprintln!("[verbose] Redirect URI: {redirect_uri}");
    }

    // Build authorization URL
    let mut auth_url = Url::parse(&endpoints.authorization_endpoint)
        .map_err(|e| format!("Invalid authorization endpoint URL: {e}"))?;
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", scope)
        .append_pair("code_challenge", &pkce.challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &state);
    // The audience the access token is for, so the API can tell a token meant
    // for it from one issued to the same client for something else.
    if let Some(audience) = audience {
        auth_url.query_pairs_mut().append_pair("audience", audience);
    }

    if verbose {
        eprintln!("[verbose] Authorization URL: {auth_url}");
    }

    eprintln!("Opening browser for authentication...");
    if open::that(auth_url.as_str()).is_err() {
        eprintln!(
            "Could not open browser automatically. Please open this URL:\n{}",
            auth_url
        );
    }

    // Wait for callback
    let (code, received_state) = wait_for_callback(&listener).await?;

    if verbose {
        eprintln!("[verbose] Received authorization code callback");
    }

    if received_state != state {
        return Err("State mismatch — possible CSRF attack".to_string());
    }

    // Exchange code for tokens
    exchange_code(
        &endpoints.token_endpoint,
        &code,
        &redirect_uri,
        client_id,
        &pkce.verifier,
        verbose,
    )
    .await
}

/// Accept a single HTTP request on the callback listener, extract `code` and `state`.
async fn wait_for_callback(listener: &TcpListener) -> Result<(String, String), String> {
    let (stream, _) = listener
        .accept()
        .await
        .map_err(|e| format!("Failed to accept callback connection: {e}"))?;

    let std_stream = stream
        .into_std()
        .map_err(|e| format!("Failed to convert stream: {e}"))?;
    std_stream
        .set_nonblocking(false)
        .map_err(|e| format!("Failed to set blocking: {e}"))?;

    let mut reader = BufReader::new(&std_stream);
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|e| format!("Failed to read request: {e}"))?;

    let path = request_line
        .split_whitespace()
        .nth(1)
        .ok_or("Invalid HTTP request")?;

    let url = Url::parse(&format!("http://localhost{path}"))
        .map_err(|e| format!("Failed to parse callback URL: {e}"))?;

    let params: HashMap<String, String> = url.query_pairs().into_owned().collect();

    if let Some(error) = params.get("error") {
        let desc = params
            .get("error_description")
            .map(|d| format!(": {d}"))
            .unwrap_or_default();
        let html = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
             <html><body><h1>Authentication Failed</h1><p>{error}{desc}</p>\
             <p>You can close this tab.</p></body></html>"
        );
        let _ = (&std_stream).write_all(html.as_bytes());
        return Err(format!("Authentication error: {error}{desc}"));
    }

    let code = params
        .get("code")
        .ok_or("No authorization code in callback")?
        .clone();
    let received_state = params.get("state").ok_or("No state in callback")?.clone();

    let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
        <html><body><h1>Authentication Successful</h1>\
        <p>You can close this tab and return to your terminal.</p></body></html>";
    (&std_stream)
        .write_all(html.as_bytes())
        .map_err(|e| format!("Failed to send response: {e}"))?;

    Ok((code, received_state))
}

/// Exchange authorization code for tokens.
async fn exchange_code(
    token_endpoint: &str,
    code: &str,
    redirect_uri: &str,
    client_id: &str,
    code_verifier: &str,
    verbose: bool,
) -> Result<Tokens, String> {
    if verbose {
        eprintln!("[verbose]   grant_type=authorization_code");
        eprintln!("[verbose]   redirect_uri={redirect_uri}");
    }
    token_request(
        token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("code_verifier", code_verifier),
        ],
        verbose,
    )
    .await
}

/// Use a refresh token to obtain a fresh `id_token` (and a rotated refresh token).
pub async fn refresh(
    token_endpoint: &str,
    client_id: &str,
    refresh_token: &str,
    verbose: bool,
) -> Result<Tokens, String> {
    if verbose {
        eprintln!("[verbose]   grant_type=refresh_token");
    }
    token_request(
        token_endpoint,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ],
        verbose,
    )
    .await
}

async fn token_request(
    token_endpoint: &str,
    form: &[(&str, &str)],
    verbose: bool,
) -> Result<Tokens, String> {
    if verbose {
        eprintln!("[verbose] POST {token_endpoint}");
    }

    let resp = crate::api::http()
        .post(token_endpoint)
        .form(form)
        .send()
        .await
        .map_err(|e| format!("Token request failed: {e}"))?;

    if verbose {
        eprintln!("[verbose] Response: {}", resp.status());
    }

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Token request failed (HTTP {status}): {body}"));
    }

    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse token response: {e}"))?;

    if verbose {
        let keys: Vec<&str> = body
            .as_object()
            .map(|o| o.keys().map(|k| k.as_str()).collect())
            .unwrap_or_default();
        eprintln!("[verbose] Token response keys: {}", keys.join(", "));
    }

    let id_token = body["id_token"]
        .as_str()
        .ok_or("No id_token in token response")?
        .to_string();
    Ok(Tokens {
        id_token,
        refresh_token: body["refresh_token"].as_str().map(String::from),
        access_token: body["access_token"].as_str().map(String::from),
        expires_in: body["expires_in"].as_i64(),
        refresh_expires_in: body["refresh_token_expires_in"]
            .as_i64()
            .or_else(|| body["refresh_expires_in"].as_i64())
            .filter(|s| *s > 0),
    })
}

struct Pkce {
    verifier: String,
    challenge: String,
}

fn generate_pkce() -> Pkce {
    let mut rng = rand::thread_rng();
    let bytes: Vec<u8> = (0..32).map(|_| rng.gen::<u8>()).collect();
    let verifier = URL_SAFE_NO_PAD.encode(&bytes);

    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());

    Pkce {
        verifier,
        challenge,
    }
}
