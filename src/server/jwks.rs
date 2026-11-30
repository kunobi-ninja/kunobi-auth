use crate::common::AuthFailReason;
use anyhow::{Context, Result};
use jsonwebtoken::errors::{Error as JwtError, ErrorKind as JwtErrorKind};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::debug;

const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Typed marker attached (via [`anyhow::Context`]) to errors that represent a
/// JWKS fetch/transport/structural fault — a *server-side* problem, as opposed
/// to a token-level rejection. `configured::is_jwks_transport_fault` detects it
/// with a downcast rather than by inspecting message text, which can embed
/// attacker-controlled values (e.g. the JWT header `kid`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct JwksFault;

impl std::fmt::Display for JwksFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JWKS provider fault")
    }
}

/// Minimum interval between forced JWKS refetches triggered by an unknown
/// `kid`. Prevents an attacker who sends garbage `kid` values from turning
/// the auth path into an amplification vector against the IdP.
const KID_MISS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// Cap on the per-token validation cache. Beyond this we evict the oldest
/// entries on insert to keep memory bounded under unique-token churn.
const VALIDATION_CACHE_MAX: usize = 4096;

/// Default clock-skew tolerance for `exp`/`nbf` checks.
///
/// `jsonwebtoken` has long defaulted `Validation::leeway` to 60s *implicitly*;
/// we set it explicitly (see [`JwksManager::with_leeway`]) so the tolerance is
/// visible and tunable, and default to the same 60s so behavior is unchanged
/// until an operator opts to narrow (or widen) it.
const DEFAULT_JWT_LEEWAY: Duration = Duration::from_secs(60);

/// Hard cap on a JWKS response body. The endpoint is operator-configured and
/// trusted, but a compromised or misbehaving IdP shouldn't be able to make us
/// buffer an unbounded body. 1 MiB comfortably fits any realistic key set.
const MAX_JWKS_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
    /// Curve for EC/OKP keys. Required by RFC 7518/8037 and checked against
    /// the token's `alg` (see `check_key_alg_binding`).
    crv: Option<String>,
    /// Intended use ("sig" / "enc"). Absent means unrestricted.
    #[serde(rename = "use")]
    use_: Option<String>,
    /// Allowed key operations (e.g. "verify"). Absent means unrestricted.
    key_ops: Option<Vec<String>>,
}

impl Jwk {
    /// Whether this key may be used to verify signatures. Per RFC 7517 a key
    /// with `use: "enc"` (or `key_ops` lacking "verify") must NOT be used for
    /// signature verification, even if its `kid` matches.
    fn is_signing_key(&self) -> bool {
        let use_ok = self.use_.as_deref().is_none_or(|u| u == "sig");
        let ops_ok = self
            .key_ops
            .as_ref()
            .is_none_or(|ops| ops.iter().any(|o| o == "verify"));
        use_ok && ops_ok
    }
}

#[derive(Debug, Clone, Deserialize)]
struct JwksResponse {
    keys: Vec<Jwk>,
}

struct CachedJwks {
    keys: Vec<Jwk>,
    fetched_at: Instant,
}

/// A validated JWT held in the validation cache. Keyed by SHA-256 of the
/// raw token plus the validation context -- the hash is for dedup, not security.
struct CachedValidation {
    claims: HashMap<String, serde_json::Value>,
    valid_until: Instant,
}

/// JWKS key manager -- fetches and caches signing keys from OIDC providers,
/// and (optionally) caches validated tokens to skip repeated crypto on hot
/// paths.
pub struct JwksManager {
    http: reqwest::Client,
    cache: RwLock<HashMap<String, CachedJwks>>,
    /// Per-URL single-flight locks so concurrent cache misses for the same
    /// JWKS URL queue behind one fetch instead of stampeding the IdP.
    /// Entries are never removed; the map is bounded by the number of
    /// distinct operator-configured JWKS URLs.
    fetch_locks: tokio::sync::Mutex<HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
    /// Per-token validation cache. `None` = disabled (default).
    validation_cache: Option<ValidationCache>,
    /// Clock-skew tolerance applied to `exp`/`nbf`, in line with
    /// `jsonwebtoken`'s `Validation::leeway`. Defaults to [`DEFAULT_JWT_LEEWAY`].
    leeway: Duration,
}

struct ValidationCache {
    /// SHA-256(token + validation context) -> validated claims + expiration.
    entries: RwLock<HashMap<[u8; 32], CachedValidation>>,
    /// Maximum cache age, capped further by each token's own `exp` claim.
    ttl: Duration,
}

/// Options for [`JwksManager::validate`] — the single params-struct behind the
/// `validate_jwt*` family. Prefer this over the positional-argument shims so
/// future knobs (per-call leeway, required claims, DPoP `cnf` checks) don't
/// need a fifth spelling.
#[derive(Debug, Clone)]
pub struct ValidateOptions {
    /// JWKS document URL (HTTPS outside loopback/test hosts).
    pub jwks_url: String,
    /// Expected `iss` claim (required, non-empty).
    pub issuer: String,
    /// Accepted `aud` values. May be empty only when `authorized_parties` is set.
    pub audience: Vec<String>,
    /// Accepted `azp` values. May be empty only when `audience` is set.
    pub authorized_parties: Vec<String>,
    /// Allowed signing algorithms (e.g. `["RS256"]`).
    pub algorithms: Vec<String>,
}

impl ValidateOptions {
    /// Build options. At least one of `audience` / `authorized_parties` must
    /// be non-empty — `validate` refuses both-empty (token confusion).
    pub fn new(
        jwks_url: impl Into<String>,
        issuer: impl Into<String>,
        audience: Vec<String>,
        authorized_parties: Vec<String>,
        algorithms: Vec<String>,
    ) -> Self {
        Self {
            jwks_url: jwks_url.into(),
            issuer: issuer.into(),
            audience,
            authorized_parties,
            algorithms,
        }
    }
}

impl JwksManager {
    /// Fallible constructor. Fails only when the HTTP client cannot be built
    /// (typically a missing rustls `CryptoProvider` in `-core` feature builds
    /// without TLS — see `client-core` docs). Prefer this over [`new`](Self::new).
    pub fn try_new() -> Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            // Never follow redirects when fetching JWKS: the URL is already
            // HTTPS-validated, and following a redirect could be steered to an
            // attacker-controlled host (SSRF / key substitution).
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context(
                "failed to build JWKS HTTP client (missing rustls CryptoProvider? \
                 install one before first use in -core builds)",
            )?;
        Ok(Self {
            http,
            cache: RwLock::new(HashMap::new()),
            fetch_locks: tokio::sync::Mutex::new(HashMap::new()),
            validation_cache: None,
            leeway: DEFAULT_JWT_LEEWAY,
        })
    }

    /// Infallible constructor. Panics only when [`try_new`](Self::try_new)
    /// fails (TLS backend misconfiguration); prefer `try_new` in libraries.
    pub fn new() -> Self {
        Self::try_new().expect("Failed to build HTTP client")
    }

    /// Set the clock-skew tolerance for `exp`/`nbf` validation.
    ///
    /// This caps how far a token's `exp` may be in the past (and `nbf`/`iat` in
    /// the future) and still validate, absorbing clock drift between the IdP
    /// and this host. Defaults to **60 seconds** — historically `jsonwebtoken`
    /// applied that implicitly; we make it explicit and tunable here. Set a
    /// smaller value to tighten the window (e.g. `Duration::from_secs(5)` when
    /// clocks are NTP-synced), or `Duration::ZERO` to disable leeway entirely.
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Enable a per-token validation cache.
    ///
    /// Validated claims are kept for `min(token.exp, ttl)` and returned
    /// directly on subsequent calls with the same token. Skips signature
    /// verification, audience/issuer parsing, and JWKS lookup -- a 10×–100×
    /// speedup on auth'd hot paths at typical request rates.
    ///
    /// **Trade-off**: a token that's revoked at the IdP stays accepted by
    /// this validator until its cache entry expires (max `ttl`). For
    /// services that need instant revocation, leave the cache off and pair
    /// with periodic `oidc::introspect` calls instead.
    ///
    /// A reasonable default is `Duration::from_secs(30)`.
    pub fn with_validation_cache(mut self, ttl: Duration) -> Self {
        self.validation_cache = Some(ValidationCache {
            entries: RwLock::new(HashMap::new()),
            ttl,
        });
        self
    }

    /// Validate a JWT against `options` and return its claims.
    ///
    /// This is the canonical entry point; [`validate_jwt`](Self::validate_jwt)
    /// and [`validate_jwt_bound`](Self::validate_jwt_bound) are thin shims.
    pub async fn validate(
        &self,
        token: &str,
        options: &ValidateOptions,
    ) -> Result<HashMap<String, serde_json::Value>> {
        self.validate_jwt_bound(
            token,
            &options.jwks_url,
            &options.issuer,
            &options.audience,
            &options.authorized_parties,
            &options.algorithms,
        )
        .await
    }

    /// Validate a JWT and return its claims.
    ///
    /// Both `issuer` and `audience` are required and validated against the `iss`
    /// / `aud` claims. Pass at least one audience. For providers that bind tokens
    /// via `azp` instead of `aud` (e.g. some OIDC session tokens), use
    /// [`JwksManager::validate_jwt_bound`] or [`JwksManager::validate`].
    pub async fn validate_jwt(
        &self,
        token: &str,
        jwks_url: &str,
        issuer: &str,
        audience: &[String],
        algorithms: &[String],
    ) -> Result<HashMap<String, serde_json::Value>> {
        self.validate_jwt_bound(token, jwks_url, issuer, audience, &[], algorithms)
            .await
    }

    /// Like [`validate_jwt`](Self::validate_jwt), but deserialize the validated
    /// claims into a caller-supplied type `T` (e.g. a typed claims struct)
    /// instead of returning an untyped map. Saves every consumer from
    /// hand-rolling the map → struct conversion.
    pub async fn validate_jwt_as<T: DeserializeOwned>(
        &self,
        token: &str,
        jwks_url: &str,
        issuer: &str,
        audience: &[String],
        algorithms: &[String],
    ) -> Result<T> {
        let claims = self
            .validate_jwt(token, jwks_url, issuer, audience, algorithms)
            .await?;
        deserialize_claims(claims)
    }

    /// Like [`validate_jwt_bound`](Self::validate_jwt_bound), but deserialize the
    /// validated claims into a caller-supplied type `T`.
    pub async fn validate_jwt_bound_as<T: DeserializeOwned>(
        &self,
        token: &str,
        jwks_url: &str,
        issuer: &str,
        audience: &[String],
        authorized_parties: &[String],
        algorithms: &[String],
    ) -> Result<T> {
        let claims = self
            .validate_jwt_bound(
                token,
                jwks_url,
                issuer,
                audience,
                authorized_parties,
                algorithms,
            )
            .await?;
        deserialize_claims(claims)
    }

    /// Validate a JWT bound by audience **or** authorized party (`azp`).
    ///
    /// `issuer` is always required. At least one of `audience` or
    /// `authorized_parties` must be non-empty — refusing both prevents accepting
    /// any validly-signed token from a shared issuer (token confusion). When
    /// `audience` is set it is validated against `aud`; when `authorized_parties`
    /// is set the token's `azp` claim must match one of them (see [`verify_azp`]).
    ///
    /// `azp` is enforced on every call (including validation-cache hits), since
    /// the cache key is keyed on the token + audience, not the azp allow-list.
    pub async fn validate_jwt_bound(
        &self,
        token: &str,
        jwks_url: &str,
        issuer: &str,
        audience: &[String],
        authorized_parties: &[String],
        algorithms: &[String],
    ) -> Result<HashMap<String, serde_json::Value>> {
        if issuer.is_empty() {
            anyhow::bail!("issuer must be set; refusing to validate JWT without issuer binding");
        }
        if audience.is_empty() && authorized_parties.is_empty() {
            anyhow::bail!(
                "refusing to validate JWT without binding: set at least one of audience or authorized_parties"
            );
        }

        let cache_key = validation_cache_key(token, jwks_url, issuer, audience, algorithms);

        // Fast path: cache hit for this exact token + validation context. The
        // signature/aud/exp checks are cached, but azp is re-checked below since
        // the cache key does not include the azp allow-list.
        let cached = if let Some(cache) = &self.validation_cache {
            let now = Instant::now();
            let entries = cache.entries.read().await;
            entries
                .get(&cache_key)
                .filter(|hit| cache_entry_is_fresh(hit.valid_until, now))
                .map(|hit| hit.claims.clone())
        } else {
            None
        };

        let claims = if let Some(claims) = cached {
            claims
        } else {
            let header = decode_header(token).context("malformed token")?;
            let kid = header.kid.as_deref();
            let allowed_algorithms = parse_algorithms(algorithms)?;
            if !allowed_algorithms.contains(&header.alg) {
                // Redaction-safe: do not echo the header alg back to the caller
                // in the user-facing message (the detail is logged server-side).
                anyhow::bail!("signing algorithm not allowed");
            }

            // Every `get_keys` failure is a server-side fault (URL validation,
            // fetch, oversized/unparseable body) — tag the chain so
            // `configured` classifies it as 500-class without string matching.
            let keys = self
                .get_keys(jwks_url, kid)
                .await
                .map_err(|e| e.context(JwksFault))?;

            let mut validation = Validation::new(header.alg);
            // jsonwebtoken only enforces a claim when present unless it is listed
            // as required. Require `iss`/`exp` always; require `aud` only on the
            // audience-bound path (azp-bound tokens legitimately omit `aud`), so
            // a signed-but-claimless token cannot slip through.
            if audience.is_empty() {
                // Bound by azp instead of aud; do not require/validate `aud`.
                validation.validate_aud = false;
                validation.set_required_spec_claims(&["exp", "iss"]);
            } else {
                validation.set_audience(audience);
                validation.set_required_spec_claims(&["exp", "aud", "iss"]);
            }
            validation.set_issuer(&[issuer]);
            validation.validate_exp = true;
            validation.validate_nbf = true;
            // Make the clock-skew tolerance explicit. `jsonwebtoken` defaults
            // `leeway` to 60s implicitly even after setting validate_exp/nbf;
            // we always assign it from `self.leeway` so the window is whatever
            // the operator configured (default still 60s — see `with_leeway`).
            validation.leeway = self.leeway.as_secs();

            let token_data = if kid.is_some() {
                // Map an unknown-`kid` lookup to a stable, redaction-safe
                // reason. `find_matching_key`'s detailed message (which echoes
                // the kid) is preserved in the error source chain for
                // server-side logs.
                let key = find_matching_key(&keys, kid)
                    .map_err(|e| e.context("unknown signing key (kid)"))?;
                // Bind kty/crv to the token alg before crypto: precise
                // rejection instead of a generic decode failure.
                check_key_alg_binding(key, &header.alg)?;
                let decoding_key = build_decoding_key(key)?;
                decode::<HashMap<String, serde_json::Value>>(token, &decoding_key, &validation)
                    .map_err(|e| {
                        // Map jsonwebtoken's ErrorKind to a specific, redaction-safe
                        // reason for the 401, keeping the original error as the
                        // source for server-side logs (it carries no token bytes).
                        let reason = jwt_error_message(&e);
                        anyhow::Error::new(e).context(reason)
                    })?
            } else {
                // `kid` is optional (RFC 7515 §4.1.4): a kid-less token from
                // an IdP with several signing keys must be tried against each
                // candidate, not just the first.
                decode_with_any_key(token, &keys, &header.alg, &validation)?
            };

            // Populate the validation cache, capping TTL by token.exp.
            if let Some(cache) = &self.validation_cache {
                insert_validated(cache, cache_key, &token_data.claims).await;
            }

            token_data.claims
        };

        // Enforce azp binding (no-op when `authorized_parties` is empty) on both
        // fresh and cached claims.
        verify_azp(&claims, authorized_parties)?;

        Ok(claims)
    }

    /// Fetch JWKS keys, optionally forcing a refetch when `wanted_kid` isn't in
    /// the cached set (capped by [`KID_MISS_REFRESH_COOLDOWN`]).
    async fn get_keys(&self, jwks_url: &str, wanted_kid: Option<&str>) -> Result<Vec<Jwk>> {
        validate_remote_auth_url(jwks_url, "JWKS")?;

        if let Some(keys) = self.cached_keys(jwks_url, wanted_kid).await {
            return Ok(keys);
        }

        // Single-flight: queue concurrent misses for the same URL behind one
        // fetch instead of stampeding the IdP (cold start, TTL expiry, or a
        // fetch pile-up during an IdP outage).
        let url_lock = {
            let mut locks = self.fetch_locks.lock().await;
            locks.entry(jwks_url.to_string()).or_default().clone()
        };
        let _fetch_guard = url_lock.lock().await;

        // Re-check: another task may have completed the fetch while we waited.
        if let Some(keys) = self.cached_keys(jwks_url, wanted_kid).await {
            return Ok(keys);
        }

        // Miss / stale / forced rotation refetch.
        debug!(url = %jwks_url, kid = ?wanted_kid, "Fetching JWKS");
        let mut resp = self
            .http
            .get(jwks_url)
            .send()
            .await
            .context("Failed to fetch JWKS")?;

        // Stream the body with a hard byte cap so a compromised/misbehaving IdP
        // can't make us buffer an unbounded response. We abort as soon as the
        // accumulated size would exceed the limit, rather than buffering first.
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("Failed to read JWKS response body")?
        {
            if body.len() + chunk.len() > MAX_JWKS_BYTES {
                anyhow::bail!("JWKS response exceeds the {MAX_JWKS_BYTES}-byte limit");
            }
            body.extend_from_slice(&chunk);
        }
        let response: JwksResponse =
            serde_json::from_slice(&body).context("Failed to parse JWKS")?;

        let keys = response.keys;
        self.cache.write().await.insert(
            jwks_url.to_string(),
            CachedJwks {
                keys: keys.clone(),
                fetched_at: std::time::Instant::now(),
            },
        );

        Ok(keys)
    }

    /// Return cached keys for `jwks_url` when the cache entry is fresh enough
    /// per [`jwks_cache_should_be_used`], else `None` (fetch required).
    async fn cached_keys(&self, jwks_url: &str, wanted_kid: Option<&str>) -> Option<Vec<Jwk>> {
        let cache = self.cache.read().await;
        let cached = cache.get(jwks_url)?;
        let kid_present = match wanted_kid {
            Some(kid) => cached.keys.iter().any(|k| k.kid.as_deref() == Some(kid)),
            None => true,
        };
        jwks_cache_should_be_used(cached.fetched_at.elapsed(), kid_present)
            .then(|| cached.keys.clone())
    }
}

impl Default for JwksManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Enforce the `azp` (authorized party) claim against an allow-list.
///
/// An empty `authorized_parties` means no constraint (returns `Ok`). Otherwise
/// the token must carry an `azp` claim whose value is in the list; a value not
/// in the list, or a missing `azp` claim, is rejected.
///
/// Apply this after [`JwksManager::validate_jwt`] on the returned claims to
/// honor an OIDC provider's `authorizedParties` configuration when validating
/// against a dynamically-selected provider (the static `super::ConfiguredAuth`
/// path applies it for you).
pub fn verify_azp(
    claims: &HashMap<String, serde_json::Value>,
    authorized_parties: &[String],
) -> Result<()> {
    if authorized_parties.is_empty() {
        return Ok(());
    }
    match claims.get("azp").and_then(|v| v.as_str()) {
        Some(azp) if authorized_parties.iter().any(|p| p == azp) => Ok(()),
        // Redaction: the top-level message reaches the 401 body /
        // `WWW-Authenticate`; keep the claim value in the source chain for
        // server-side logs only.
        Some(azp) => {
            Err(anyhow::anyhow!("azp {azp:?} is not in authorizedParties")
                .context("unauthorized azp"))
        }
        None => anyhow::bail!("missing azp claim (authorizedParties is configured)"),
    }
}

/// Pure predicate for the validation-cache hit check. Extracted from
/// [`JwksManager::validate_jwt`] so the comparison is exercised directly
/// by unit tests -- mutation operators (`>` -> `<`, `>=`, `==`) are pinned
/// by `test_cache_entry_is_fresh_*`.
fn cache_entry_is_fresh(valid_until: Instant, now: Instant) -> bool {
    valid_until > now
}

/// Pure predicate for the JWKS cache hit decision. Extracted so the two
/// boundary comparisons (`< JWKS_CACHE_TTL` and `>= KID_MISS_REFRESH_COOLDOWN`)
/// are pinned by unit tests. Returns true when the cached keys can be
/// returned directly (no refetch needed).
///
/// Logic: use the cache iff it is *fresh* (within TTL) AND either the kid
/// is present OR we have not yet cooled down enough to allow a kid-miss
/// refetch. The cooldown rate-limits refetches against the IdP when an
/// attacker fires garbage `kid`s at us.
fn jwks_cache_should_be_used(age: Duration, kid_present: bool) -> bool {
    let fresh = age < JWKS_CACHE_TTL;
    let cooled_down = age >= KID_MISS_REFRESH_COOLDOWN;
    fresh && (kid_present || !cooled_down)
}

fn validation_cache_key(
    token: &str,
    jwks_url: &str,
    issuer: &str,
    audience: &[String],
    algorithms: &[String],
) -> [u8; 32] {
    let mut h = Sha256::new();
    update_hash_part(&mut h, token);
    update_hash_part(&mut h, jwks_url);
    update_hash_part(&mut h, issuer);
    update_hash_len(&mut h, audience.len());
    for aud in audience {
        update_hash_part(&mut h, aud);
    }
    update_hash_len(&mut h, algorithms.len());
    for alg in algorithms {
        update_hash_part(&mut h, alg);
    }
    h.finalize().into()
}

fn update_hash_part(h: &mut Sha256, value: &str) {
    update_hash_len(h, value.len());
    h.update(value.as_bytes());
}

fn update_hash_len(h: &mut Sha256, len: usize) {
    h.update((len as u64).to_be_bytes());
}

async fn insert_validated(
    cache: &ValidationCache,
    cache_key: [u8; 32],
    claims: &HashMap<String, serde_json::Value>,
) {
    let now = Instant::now();
    // Cap cache lifetime at the token's own exp claim. Tokens already
    // checked validate_exp, so exp is in the future; we just don't want
    // to keep them past it.
    // `as_i64` alone would miss float `exp` values (e.g. `1770000000.5`),
    // which jsonwebtoken accepts as valid — falling back to the full TTL and
    // keeping the entry past expiry. Floor floats so the cap errs earlier.
    let token_exp_in = claims
        .get("exp")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.floor() as i64)))
        .map(|exp| {
            let now_unix = jiff::Timestamp::now().as_second();
            Duration::from_secs(exp.saturating_sub(now_unix).max(0) as u64)
        })
        .unwrap_or(cache.ttl);
    let lifetime = std::cmp::min(token_exp_in, cache.ttl);
    let valid_until = now + lifetime;

    let mut entries = cache.entries.write().await;

    // Evict expired entries opportunistically. Cheap because the map is
    // bounded by VALIDATION_CACHE_MAX.
    entries.retain(|_, v| v.valid_until > now);

    // Hard cap on size: drop oldest-by-valid_until until under the limit.
    // Capacity-driven evictions are visible to operators -- a sustained
    // stream means a hostile (or just chatty) client is filling the cache
    // with unique tokens faster than legitimate ones expire, and legit
    // entries are paying for it. The warning is rate-limited by virtue of
    // only firing on actual evictions; under the typical "small token
    // population, cache fits everyone" regime it never fires.
    let mut evicted_due_to_cap = 0u32;
    while entries.len() >= VALIDATION_CACHE_MAX {
        if let Some(oldest_key) = entries
            .iter()
            .min_by_key(|(_, v)| v.valid_until)
            .map(|(k, _)| *k)
        {
            entries.remove(&oldest_key);
            evicted_due_to_cap += 1;
        } else {
            break;
        }
    }
    if evicted_due_to_cap > 0 {
        tracing::warn!(
            evicted = evicted_due_to_cap,
            cap = VALIDATION_CACHE_MAX,
            "validation cache at capacity; evicted {evicted_due_to_cap} live entries to fit a new token. \
             Sustained logging of this message means a high-cardinality token stream is flushing legit entries -- \
             investigate the source or raise the cap."
        );
    }

    entries.insert(
        cache_key,
        CachedValidation {
            claims: claims.clone(),
            valid_until,
        },
    );
}

/// Decode a kid-less token by trying every usable signing key in the set.
///
/// A claims-level failure (expired, wrong audience/issuer, missing required
/// claim) proves the signature verified under that key, so it is surfaced
/// immediately as the real reason. Signature/key failures move on to the next
/// candidate; if no key verifies, the last such error is returned with the
/// same redaction-safe mapping as the single-key path.
fn decode_with_any_key(
    token: &str,
    keys: &[Jwk],
    alg: &Algorithm,
    validation: &Validation,
) -> Result<jsonwebtoken::TokenData<HashMap<String, serde_json::Value>>> {
    let mut last_err: Option<anyhow::Error> = None;
    for key in keys.iter().filter(|k| k.is_signing_key()) {
        // Skip keys whose type/curve cannot speak this alg before crypto.
        if let Err(e) = check_key_alg_binding(key, alg) {
            last_err = Some(e);
            continue;
        }
        let decoding_key = match build_decoding_key(key) {
            Ok(k) => k,
            Err(e) => {
                // Key unusable for this algorithm (wrong kty, malformed
                // parameters) — skip it, remember why in case nothing works.
                last_err = Some(e);
                continue;
            }
        };
        match decode::<HashMap<String, serde_json::Value>>(token, &decoding_key, validation) {
            Ok(data) => return Ok(data),
            Err(e) if is_claims_error(&e) => {
                let reason = jwt_error_message(&e);
                return Err(anyhow::Error::new(e).context(reason));
            }
            Err(e) => {
                let reason = jwt_error_message(&e);
                last_err = Some(anyhow::Error::new(e).context(reason));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!("JWKS has no usable signing key").context("unknown signing key (kid)")
    }))
}

/// Whether a `jsonwebtoken` error concerns the *claims* (checked only after
/// the signature verified) rather than the signature/key itself.
fn is_claims_error(err: &JwtError) -> bool {
    matches!(
        err.kind(),
        JwtErrorKind::ExpiredSignature
            | JwtErrorKind::ImmatureSignature
            | JwtErrorKind::InvalidIssuer
            | JwtErrorKind::InvalidAudience
            | JwtErrorKind::InvalidSubject
            | JwtErrorKind::MissingRequiredClaim(_)
    )
}

fn find_matching_key<'a>(keys: &'a [Jwk], kid: Option<&str>) -> Result<&'a Jwk> {
    if let Some(kid) = kid {
        keys.iter()
            .find(|k| k.kid.as_deref() == Some(kid) && k.is_signing_key())
            .ok_or_else(|| anyhow::anyhow!("No signing key found with kid: {kid}"))
    } else {
        keys.iter()
            .find(|k| k.is_signing_key())
            .ok_or_else(|| anyhow::anyhow!("JWKS has no usable signing key"))
    }
}

/// Derive the conventional OIDC JWKS URL for an issuer:
/// `{issuer}/.well-known/jwks.json` (a trailing slash on `issuer` is handled).
///
/// This is the standard discovery location. If a provider advertises a
/// non-standard `jwks_uri` in its OpenID configuration, pass that URL to
/// [`JwksManager::validate_jwt`] directly instead.
pub fn standard_jwks_url(issuer: &str) -> String {
    format!("{}/.well-known/jwks.json", issuer.trim_end_matches('/'))
}

/// Deserialize a validated claims map into a caller-supplied type.
fn deserialize_claims<T: DeserializeOwned>(
    claims: HashMap<String, serde_json::Value>,
) -> Result<T> {
    serde_json::from_value(serde_json::Value::Object(claims.into_iter().collect()))
        .context("validated JWT claims did not deserialize into the requested type")
}

/// Map a `jsonwebtoken` validation error to a specific, redaction-safe
/// human-readable reason suitable for a 401 body / `WWW-Authenticate`
/// `error_description`.
///
/// The returned `&'static str` never contains token bytes, claim values, or
/// key material — only the *class* of failure, so it is safe to surface to the
/// caller. Use the original error (kept in the source chain) for verbose
/// server-side logs.
pub fn jwt_error_message(err: &JwtError) -> &'static str {
    jwt_fail_reason(err).message()
}

/// Classify a `jsonwebtoken` validation error into a typed, machine-readable
/// [`AuthFailReason`] — the structured counterpart to [`jwt_error_message`]
/// (which is just `jwt_fail_reason(err).message()`). Single-sources the
/// failure taxonomy so the human string and the metrics label can never drift.
///
/// Like `jwt_error_message`, the result never carries token bytes or claim
/// values — only the *class* of failure.
pub fn jwt_fail_reason(err: &JwtError) -> AuthFailReason {
    match err.kind() {
        JwtErrorKind::ExpiredSignature => AuthFailReason::Expired,
        JwtErrorKind::InvalidAudience => AuthFailReason::AudienceMismatch,
        JwtErrorKind::InvalidIssuer => AuthFailReason::IssuerMismatch,
        JwtErrorKind::ImmatureSignature => AuthFailReason::NotYetValid,
        JwtErrorKind::InvalidSignature => AuthFailReason::InvalidSignature,
        JwtErrorKind::InvalidAlgorithm => AuthFailReason::AlgorithmNotAllowed,
        JwtErrorKind::MissingRequiredClaim(_) => AuthFailReason::MissingRequiredClaim,
        // InvalidToken / Base64 / Json / Utf8 / InvalidClaimFormat and any
        // future shape errors collapse to a generic, safe "malformed token".
        _ => AuthFailReason::MalformedToken,
    }
}

fn parse_algorithms(algorithms: &[String]) -> Result<Vec<Algorithm>> {
    if algorithms.is_empty() {
        return Ok(vec![Algorithm::RS256]);
    }
    algorithms.iter().map(|alg| parse_algorithm(alg)).collect()
}

fn parse_algorithm(alg: &str) -> Result<Algorithm> {
    match alg {
        "RS256" => Ok(Algorithm::RS256),
        "RS384" => Ok(Algorithm::RS384),
        "RS512" => Ok(Algorithm::RS512),
        "ES256" => Ok(Algorithm::ES256),
        "ES384" => Ok(Algorithm::ES384),
        "PS256" => Ok(Algorithm::PS256),
        "PS384" => Ok(Algorithm::PS384),
        "PS512" => Ok(Algorithm::PS512),
        "EdDSA" => Ok(Algorithm::EdDSA),
        _ => anyhow::bail!("Unsupported algorithm: {alg}"),
    }
}

fn validate_remote_auth_url(url: &str, kind: &str) -> Result<()> {
    let parsed =
        reqwest::Url::parse(url).with_context(|| format!("{kind} URL is invalid: {url}"))?;

    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_url(&parsed) => Ok(()),
        "http" => {
            anyhow::bail!("{kind} URL must use https outside loopback/test hosts: {url}")
        }
        scheme => anyhow::bail!("{kind} URL must use https, got {scheme}: {url}"),
    }
}

fn is_loopback_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Bind the selected JWK to the token's `alg` before any crypto.
///
/// `jsonwebtoken` would reject a kty/alg mismatch at decode time, but with a
/// generic error. Checking explicitly turns key confusion (e.g. an RSA key
/// selected by `kid` for an ES256 token, or a P-384 key for ES256) into a
/// precise, redaction-safe rejection — and pins the `crv` claim instead of
/// leaving it unread.
fn check_key_alg_binding(key: &Jwk, alg: &Algorithm) -> Result<()> {
    let need_crv = |want: &str| match key.crv.as_deref() {
        Some(got) if got == want => Ok(()),
        Some(got) => anyhow::bail!("JWK curve {got:?} does not match token alg {alg:?}"),
        None => anyhow::bail!("JWK is missing the required 'crv' for token alg {alg:?}"),
    };
    match (key.kty.as_str(), alg) {
        ("RSA", Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512)
        | ("RSA", Algorithm::PS256 | Algorithm::PS384 | Algorithm::PS512) => Ok(()),
        ("EC", Algorithm::ES256) => need_crv("P-256"),
        ("EC", Algorithm::ES384) => need_crv("P-384"),
        ("OKP", Algorithm::EdDSA) => need_crv("Ed25519"),
        (kty, _) => anyhow::bail!("JWK type {kty:?} does not match token alg {alg:?}"),
    }
}

fn build_decoding_key(key: &Jwk) -> Result<DecodingKey> {
    crate::common::crypto::ensure_crypto_provider();
    match key.kty.as_str() {
        "RSA" => {
            let n = key
                .n
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("RSA key missing 'n'"))?;
            let e = key
                .e
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("RSA key missing 'e'"))?;
            Ok(DecodingKey::from_rsa_components(n, e)?)
        }
        "EC" => {
            let x = key
                .x
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("EC key missing 'x'"))?;
            let y = key
                .y
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("EC key missing 'y'"))?;
            Ok(DecodingKey::from_ec_components(x, y)?)
        }
        "OKP" => {
            let x = key
                .x
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("OKP key missing 'x'"))?;
            Ok(DecodingKey::from_ed_components(x)?)
        }
        kty => anyhow::bail!("Unsupported key type: {kty}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_algorithm_rs256() {
        let alg = parse_algorithm("RS256").unwrap();
        assert_eq!(alg, Algorithm::RS256);
    }

    #[test]
    fn test_parse_algorithm_rs384() {
        let alg = parse_algorithm("RS384").unwrap();
        assert_eq!(alg, Algorithm::RS384);
    }

    #[test]
    fn test_parse_algorithm_rs512() {
        let alg = parse_algorithm("RS512").unwrap();
        assert_eq!(alg, Algorithm::RS512);
    }

    #[test]
    fn test_parse_algorithm_es256() {
        let alg = parse_algorithm("ES256").unwrap();
        assert_eq!(alg, Algorithm::ES256);
    }

    #[test]
    fn test_parse_algorithm_es384() {
        let alg = parse_algorithm("ES384").unwrap();
        assert_eq!(alg, Algorithm::ES384);
    }

    #[test]
    fn test_parse_algorithm_ps256() {
        let alg = parse_algorithm("PS256").unwrap();
        assert_eq!(alg, Algorithm::PS256);
    }

    #[test]
    fn test_parse_algorithm_ps384() {
        let alg = parse_algorithm("PS384").unwrap();
        assert_eq!(alg, Algorithm::PS384);
    }

    #[test]
    fn test_parse_algorithm_ps512() {
        let alg = parse_algorithm("PS512").unwrap();
        assert_eq!(alg, Algorithm::PS512);
    }

    #[test]
    fn test_parse_algorithm_eddsa() {
        let alg = parse_algorithm("EdDSA").unwrap();
        assert_eq!(alg, Algorithm::EdDSA);
    }

    #[test]
    fn test_parse_algorithm_unsupported() {
        let result = parse_algorithm("HS256");
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Unsupported algorithm"));
    }

    #[test]
    fn test_parse_algorithms_empty_defaults_to_rs256() {
        let algs = parse_algorithms(&[]).unwrap();
        assert_eq!(algs, vec![Algorithm::RS256]);
    }

    #[test]
    fn test_parse_algorithms_preserves_multiple_allowed_algs() {
        let algs = parse_algorithms(&["RS256".to_string(), "ES256".to_string()]).unwrap();
        assert_eq!(algs, vec![Algorithm::RS256, Algorithm::ES256]);
    }

    #[test]
    fn test_validate_remote_auth_url_accepts_https() {
        validate_remote_auth_url("https://issuer.example.com/jwks", "JWKS").unwrap();
    }

    #[test]
    fn test_validate_remote_auth_url_accepts_loopback_http() {
        validate_remote_auth_url("http://127.0.0.1:3000/jwks", "JWKS").unwrap();
        validate_remote_auth_url("http://localhost:3000/jwks", "JWKS").unwrap();
        validate_remote_auth_url("http://[::1]:3000/jwks", "JWKS").unwrap();
    }

    #[test]
    fn test_validate_remote_auth_url_rejects_plaintext_remote() {
        let err = validate_remote_auth_url("http://issuer.example.com/jwks", "JWKS").unwrap_err();
        assert!(err.to_string().contains("must use https"));
    }

    #[test]
    fn test_build_decoding_key_rsa() {
        // Use real base64url-encoded RSA components (small test values)
        let jwk = Jwk {
            kid: Some("rsa-key-1".to_string()),
            kty: "RSA".to_string(),
            // These are base64url-encoded values for a minimal RSA public key
            n: Some("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw".to_string()),
            e: Some("AQAB".to_string()),
            x: None,
            y: None,
            crv: None,
            use_: None,
            key_ops: None,
        };
        let result = build_decoding_key(&jwk);
        assert!(result.is_ok());
    }

    #[test]
    fn test_build_decoding_key_rsa_missing_n() {
        let jwk = Jwk {
            kid: None,
            kty: "RSA".to_string(),
            n: None,
            e: Some("AQAB".to_string()),
            x: None,
            y: None,
            crv: None,
            use_: None,
            key_ops: None,
        };
        let result = build_decoding_key(&jwk);
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("missing 'n'"));
    }

    #[test]
    fn test_build_decoding_key_rsa_missing_e() {
        let jwk = Jwk {
            kid: None,
            kty: "RSA".to_string(),
            n: Some("abc".to_string()),
            e: None,
            x: None,
            y: None,
            crv: None,
            use_: None,
            key_ops: None,
        };
        let result = build_decoding_key(&jwk);
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("missing 'e'"));
    }

    #[test]
    fn test_build_decoding_key_ec_missing_x() {
        let jwk = Jwk {
            kid: None,
            kty: "EC".to_string(),
            n: None,
            e: None,
            x: None,
            y: Some("y-val".to_string()),
            crv: Some("P-256".to_string()),
            use_: None,
            key_ops: None,
        };
        let result = build_decoding_key(&jwk);
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("missing 'x'"));
    }

    #[test]
    fn test_build_decoding_key_ec_missing_y() {
        let jwk = Jwk {
            kid: None,
            kty: "EC".to_string(),
            n: None,
            e: None,
            x: Some("x-val".to_string()),
            y: None,
            crv: Some("P-256".to_string()),
            use_: None,
            key_ops: None,
        };
        let result = build_decoding_key(&jwk);
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("missing 'y'"));
    }

    #[test]
    fn test_build_decoding_key_okp_missing_x() {
        let jwk = Jwk {
            kid: None,
            kty: "OKP".to_string(),
            n: None,
            e: None,
            x: None,
            y: None,
            crv: Some("Ed25519".to_string()),
            use_: None,
            key_ops: None,
        };
        let result = build_decoding_key(&jwk);
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("missing 'x'"));
    }

    #[test]
    fn test_build_decoding_key_unsupported_kty() {
        let jwk = Jwk {
            kid: None,
            kty: "oct".to_string(),
            n: None,
            e: None,
            x: None,
            y: None,
            crv: None,
            use_: None,
            key_ops: None,
        };
        let result = build_decoding_key(&jwk);
        assert!(result.is_err());
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("Unsupported key type")
        );
    }

    fn key_binding_fixture(kty: &str, crv: Option<&str>) -> Jwk {
        Jwk {
            kid: None,
            kty: kty.to_string(),
            n: None,
            e: None,
            x: None,
            y: None,
            crv: crv.map(str::to_string),
            use_: None,
            key_ops: None,
        }
    }

    #[test]
    fn key_alg_binding_accepts_matching_pairs() {
        assert!(
            check_key_alg_binding(&key_binding_fixture("RSA", None), &Algorithm::RS256).is_ok()
        );
        assert!(
            check_key_alg_binding(&key_binding_fixture("RSA", None), &Algorithm::PS512).is_ok()
        );
        assert!(
            check_key_alg_binding(&key_binding_fixture("EC", Some("P-256")), &Algorithm::ES256)
                .is_ok()
        );
        assert!(
            check_key_alg_binding(&key_binding_fixture("EC", Some("P-384")), &Algorithm::ES384)
                .is_ok()
        );
        assert!(
            check_key_alg_binding(
                &key_binding_fixture("OKP", Some("Ed25519")),
                &Algorithm::EdDSA
            )
            .is_ok()
        );
    }

    #[test]
    fn key_alg_binding_rejects_confusion() {
        // RSA key for an EC token.
        assert!(
            check_key_alg_binding(&key_binding_fixture("RSA", None), &Algorithm::ES256).is_err()
        );
        // P-384 key for ES256.
        assert!(
            check_key_alg_binding(&key_binding_fixture("EC", Some("P-384")), &Algorithm::ES256)
                .is_err()
        );
        // EC key with no curve at all.
        assert!(
            check_key_alg_binding(&key_binding_fixture("EC", None), &Algorithm::ES256).is_err()
        );
        // Unknown key type.
        assert!(
            check_key_alg_binding(&key_binding_fixture("oct", None), &Algorithm::RS256).is_err()
        );
    }

    #[test]
    fn test_find_matching_key_by_kid() {
        let keys = vec![
            Jwk {
                kid: Some("key-1".to_string()),
                kty: "RSA".to_string(),
                n: Some("n1".to_string()),
                e: Some("e1".to_string()),
                x: None,
                y: None,
                crv: None,
                use_: None,
                key_ops: None,
            },
            Jwk {
                kid: Some("key-2".to_string()),
                kty: "RSA".to_string(),
                n: Some("n2".to_string()),
                e: Some("e2".to_string()),
                x: None,
                y: None,
                crv: None,
                use_: None,
                key_ops: None,
            },
        ];
        let found = find_matching_key(&keys, Some("key-2")).unwrap();
        assert_eq!(found.kid.as_deref(), Some("key-2"));
        assert_eq!(found.n.as_deref(), Some("n2"));
    }

    #[test]
    fn test_find_matching_key_no_kid_returns_first() {
        let keys = vec![Jwk {
            kid: Some("only".to_string()),
            kty: "RSA".to_string(),
            n: Some("n".to_string()),
            e: Some("e".to_string()),
            x: None,
            y: None,
            crv: None,
            use_: None,
            key_ops: None,
        }];
        let found = find_matching_key(&keys, None).unwrap();
        assert_eq!(found.kid.as_deref(), Some("only"));
    }

    #[test]
    fn test_find_matching_key_empty_keys() {
        let keys: Vec<Jwk> = vec![];
        let result = find_matching_key(&keys, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_find_matching_key_kid_not_found() {
        let keys = vec![Jwk {
            kid: Some("key-1".to_string()),
            kty: "RSA".to_string(),
            n: None,
            e: None,
            x: None,
            y: None,
            crv: None,
            use_: None,
            key_ops: None,
        }];
        let result = find_matching_key(&keys, Some("nonexistent"));
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No signing key found")
        );
    }

    fn rsa_key(kid: &str, use_: Option<&str>, key_ops: Option<Vec<&str>>) -> Jwk {
        Jwk {
            kid: Some(kid.to_string()),
            kty: "RSA".to_string(),
            n: None,
            e: None,
            x: None,
            y: None,
            crv: None,
            use_: use_.map(String::from),
            key_ops: key_ops.map(|v| v.into_iter().map(String::from).collect()),
        }
    }

    #[test]
    fn test_find_matching_key_rejects_enc_key() {
        // A key whose `use` is "enc" must not be selected for verification,
        // even when its kid matches.
        let keys = vec![rsa_key("k", Some("enc"), None)];
        assert!(find_matching_key(&keys, Some("k")).is_err());
    }

    #[test]
    fn test_find_matching_key_rejects_non_verify_key_ops() {
        let keys = vec![rsa_key("k", None, Some(vec!["encrypt"]))];
        assert!(find_matching_key(&keys, Some("k")).is_err());
    }

    #[test]
    fn test_find_matching_key_accepts_sig_key() {
        let keys = vec![rsa_key("k", Some("sig"), Some(vec!["verify"]))];
        assert!(find_matching_key(&keys, Some("k")).is_ok());
        // Absent use/key_ops is unrestricted (accepted).
        let keys2 = vec![rsa_key("k2", None, None)];
        assert!(find_matching_key(&keys2, Some("k2")).is_ok());
    }

    #[test]
    fn test_standard_jwks_url_handles_trailing_slash() {
        assert_eq!(
            standard_jwks_url("https://issuer.example.com"),
            "https://issuer.example.com/.well-known/jwks.json"
        );
        assert_eq!(
            standard_jwks_url("https://issuer.example.com/"),
            "https://issuer.example.com/.well-known/jwks.json"
        );
    }

    #[test]
    fn test_deserialize_claims_into_typed_struct() {
        #[derive(serde::Deserialize)]
        struct Claims {
            sub: String,
            email: Option<String>,
        }
        let mut map: HashMap<String, serde_json::Value> = HashMap::new();
        map.insert("sub".into(), serde_json::Value::from("user-1"));
        map.insert("email".into(), serde_json::Value::from("u@example.com"));
        map.insert("ignored_extra".into(), serde_json::Value::from(42));
        let c: Claims = deserialize_claims(map).unwrap();
        assert_eq!(c.sub, "user-1");
        assert_eq!(c.email.as_deref(), Some("u@example.com"));
    }

    #[test]
    fn test_deserialize_claims_errors_on_missing_required_field() {
        #[derive(serde::Deserialize)]
        struct Claims {
            #[allow(dead_code)]
            sub: String,
        }
        let map: HashMap<String, serde_json::Value> = HashMap::new();
        assert!(deserialize_claims::<Claims>(map).is_err());
    }

    #[test]
    fn test_jwks_manager_new_does_not_panic() {
        let _manager = JwksManager::new();
    }

    #[test]
    fn test_jwks_manager_default() {
        let _manager = JwksManager::default();
    }

    #[tokio::test]
    async fn test_validate_jwt_rejects_empty_audience() {
        let mgr = JwksManager::new();
        let err = mgr
            .validate_jwt("token", "https://x/jwks", "https://issuer", &[], &[])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("audience"));
    }

    #[tokio::test]
    async fn test_validate_jwt_rejects_empty_issuer() {
        let mgr = JwksManager::new();
        let err = mgr
            .validate_jwt("token", "https://x/jwks", "", &["aud".to_string()], &[])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("issuer"));
    }

    #[tokio::test]
    async fn test_validate_jwt_bound_rejects_when_aud_and_azp_both_empty() {
        let mgr = JwksManager::new();
        let err = mgr
            .validate_jwt_bound("token", "https://x/jwks", "https://issuer", &[], &[], &[])
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("at least one of audience or authorized_parties")
        );
    }

    #[tokio::test]
    async fn test_validate_jwt_bound_still_requires_issuer() {
        let mgr = JwksManager::new();
        let err = mgr
            .validate_jwt_bound(
                "token",
                "https://x/jwks",
                "",
                &[],
                &["cli".to_string()],
                &[],
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("issuer"));
    }

    // ── Validation-cache behaviour ────────────────────────────────────────

    #[test]
    fn test_validation_cache_disabled_by_default() {
        let mgr = JwksManager::new();
        assert!(mgr.validation_cache.is_none());
    }

    #[tokio::test]
    async fn test_validation_cache_capped_by_token_exp() {
        let cache = ValidationCache {
            entries: RwLock::new(HashMap::new()),
            ttl: Duration::from_secs(300),
        };

        let now_unix = jiff::Timestamp::now().as_second();
        let mut claims: HashMap<String, serde_json::Value> = HashMap::new();
        // Token expires in 5s -- well below the 300s ttl.
        claims.insert("exp".into(), serde_json::Value::from(now_unix + 5));

        let key = validation_cache_key(
            "token-A",
            "https://issuer.example.com/jwks",
            "https://issuer.example.com",
            &["aud".to_string()],
            &["RS256".to_string()],
        );
        insert_validated(&cache, key, &claims).await;

        let entries = cache.entries.read().await;
        let entry = entries.get(&key).unwrap();
        let lifetime = entry.valid_until.saturating_duration_since(Instant::now());
        assert!(
            lifetime <= Duration::from_secs(6) && lifetime >= Duration::from_secs(4),
            "lifetime should be capped near the 5s token exp, got {lifetime:?}"
        );
    }

    #[tokio::test]
    async fn test_validation_cache_evicts_when_full() {
        let cache = ValidationCache {
            entries: RwLock::new(HashMap::new()),
            ttl: Duration::from_secs(300),
        };
        let now_unix = jiff::Timestamp::now().as_second();

        // Pre-fill to the cap with synthetic entries that have varying exps
        // (so eviction can pick a clear "oldest" by valid_until).
        for i in 0..VALIDATION_CACHE_MAX {
            let mut claims: HashMap<String, serde_json::Value> = HashMap::new();
            claims.insert(
                "exp".into(),
                serde_json::Value::from(now_unix + 60 + i as i64),
            );
            let key = validation_cache_key(
                &format!("token-{i}"),
                "https://issuer.example.com/jwks",
                "https://issuer.example.com",
                &["aud".to_string()],
                &["RS256".to_string()],
            );
            insert_validated(&cache, key, &claims).await;
        }
        assert_eq!(cache.entries.read().await.len(), VALIDATION_CACHE_MAX);

        // One more insert must evict to stay at the cap.
        let mut claims: HashMap<String, serde_json::Value> = HashMap::new();
        claims.insert("exp".into(), serde_json::Value::from(now_unix + 9999));
        let new_key = validation_cache_key(
            "token-new",
            "https://issuer.example.com/jwks",
            "https://issuer.example.com",
            &["aud".to_string()],
            &["RS256".to_string()],
        );
        insert_validated(&cache, new_key, &claims).await;
        assert_eq!(cache.entries.read().await.len(), VALIDATION_CACHE_MAX);

        // The shortest-lived entry (token-0) should be the one evicted.
        let entries = cache.entries.read().await;
        let old_key = validation_cache_key(
            "token-0",
            "https://issuer.example.com/jwks",
            "https://issuer.example.com",
            &["aud".to_string()],
            &["RS256".to_string()],
        );
        assert!(
            !entries.contains_key(&old_key),
            "expected token-0 to be evicted"
        );
        assert!(entries.contains_key(&new_key));
    }

    #[test]
    fn test_validation_cache_key_is_context_sensitive() {
        let key = validation_cache_key(
            "token",
            "https://issuer.example.com/jwks",
            "https://issuer.example.com",
            &["aud-a".to_string()],
            &["RS256".to_string()],
        );

        // Same input -> same digest. Sanity check on the cache key fn.
        assert_eq!(
            key,
            validation_cache_key(
                "token",
                "https://issuer.example.com/jwks",
                "https://issuer.example.com",
                &["aud-a".to_string()],
                &["RS256".to_string()],
            )
        );
        assert_ne!(
            key,
            validation_cache_key(
                "token",
                "https://issuer.example.com/jwks",
                "https://issuer.example.com",
                &["aud-b".to_string()],
                &["RS256".to_string()],
            )
        );
        assert_ne!(
            key,
            validation_cache_key(
                "token",
                "https://other.example.com/jwks",
                "https://issuer.example.com",
                &["aud-a".to_string()],
                &["RS256".to_string()],
            )
        );
    }

    // Mutation-killer tests for the cache freshness predicate. cargo-mutants
    // tries `>` -> `<`, `>=`, `==`; each of these tests fails for at least
    // one mutant.

    #[tokio::test]
    async fn float_exp_still_caps_validation_cache_lifetime() {
        // jsonwebtoken accepts float `exp` claims; the cache cap must honour
        // them instead of silently falling back to the full TTL.
        let cache = ValidationCache {
            entries: RwLock::new(HashMap::new()),
            ttl: Duration::from_secs(300),
        };
        let mut claims = HashMap::new();
        let exp = jiff::Timestamp::now().as_second() as f64 + 5.5;
        claims.insert("exp".to_string(), serde_json::json!(exp));

        insert_validated(&cache, [7u8; 32], &claims).await;

        let entries = cache.entries.read().await;
        let entry = entries.get(&[7u8; 32]).expect("entry inserted");
        // Capped by (floored) exp — well under the 300s TTL.
        assert!(entry.valid_until <= Instant::now() + Duration::from_secs(6));
    }

    #[test]
    fn test_cache_entry_is_fresh_future_is_true() {
        // valid_until in the future -> fresh. Kills `>` -> `<` and `>` -> `==`.
        let now = Instant::now();
        assert!(cache_entry_is_fresh(now + Duration::from_secs(1), now));
    }

    #[test]
    fn test_cache_entry_is_fresh_past_is_false() {
        // valid_until in the past -> stale. Kills `>` -> `<` (would return
        // true) and `>` -> `>=` (still false here, but the future case
        // separately pins `>=`).
        let now = Instant::now();
        assert!(!cache_entry_is_fresh(now - Duration::from_secs(1), now));
    }

    #[test]
    fn test_cache_entry_is_fresh_equal_is_false() {
        // valid_until == now -> stale (the cache lifetime is half-open
        // (start, valid_until]; at the boundary moment, it's done). Kills
        // `>` -> `>=` (would return true) and `>` -> `==` (would return true).
        let now = Instant::now();
        assert!(!cache_entry_is_fresh(now, now));
    }

    // Mutation-killer tests for `jwks_cache_should_be_used`. The function
    // composes two comparisons (TTL check + cooldown check); these tests
    // exercise both sides of each boundary independently.

    #[test]
    fn jwks_cache_use_fresh_kid_present() {
        // Within TTL, kid present -> use cache.
        // Kills the TTL `<` operator (mutated to `>` would return false).
        assert!(jwks_cache_should_be_used(Duration::from_secs(10), true));
    }

    #[test]
    fn jwks_cache_no_use_when_stale() {
        // Past TTL -> never use cache, regardless of kid.
        // Kills the `&&` -> `||` mutation (would say "use" because kid_present=true).
        assert!(!jwks_cache_should_be_used(
            JWKS_CACHE_TTL + Duration::from_secs(1),
            true
        ));
    }

    #[test]
    fn jwks_cache_use_when_kid_missing_but_within_cooldown() {
        // Within TTL, kid missing, age < cooldown -> use cache (rate-limit
        // refetch). Kills cooldown `>=` -> `<` (would return false because
        // !cooled_down would flip).
        assert!(jwks_cache_should_be_used(
            Duration::from_secs(5), // < KID_MISS_REFRESH_COOLDOWN (30s)
            false,
        ));
    }

    #[test]
    fn jwks_cache_no_use_when_kid_missing_past_cooldown() {
        // Within TTL, kid missing, age >= cooldown -> refetch (don't use
        // cache). Kills cooldown `>=` -> `>` for the boundary moment, and
        // pins the inverted-meaning mutants.
        assert!(!jwks_cache_should_be_used(
            KID_MISS_REFRESH_COOLDOWN + Duration::from_secs(1),
            false,
        ));
    }

    #[test]
    fn jwks_cache_boundary_at_cooldown_exact() {
        // age == KID_MISS_REFRESH_COOLDOWN: `>=` says cooled_down=true,
        // so we refetch. Pins `>=` vs `>` distinction.
        assert!(!jwks_cache_should_be_used(KID_MISS_REFRESH_COOLDOWN, false,));
    }

    #[test]
    fn jwks_cache_boundary_at_ttl_exact() {
        // age == JWKS_CACHE_TTL: `<` says fresh=false (boundary is half-open),
        // so we refetch. Kills `<` -> `<=` (would say still-fresh).
        assert!(!jwks_cache_should_be_used(JWKS_CACHE_TTL, true));
    }

    fn claims_with_azp(azp: Option<&str>) -> HashMap<String, serde_json::Value> {
        let mut m = HashMap::new();
        if let Some(azp) = azp {
            m.insert("azp".to_string(), serde_json::Value::from(azp));
        }
        m
    }

    #[test]
    fn verify_azp_skips_when_allow_list_empty() {
        assert!(verify_azp(&claims_with_azp(None), &[]).is_ok());
        assert!(verify_azp(&claims_with_azp(Some("anything")), &[]).is_ok());
    }

    #[test]
    fn verify_azp_accepts_listed_party() {
        let allowed = vec!["cli".to_string(), "web".to_string()];
        assert!(verify_azp(&claims_with_azp(Some("web")), &allowed).is_ok());
    }

    #[test]
    fn verify_azp_rejects_unlisted_party() {
        let allowed = vec!["cli".to_string()];
        assert!(verify_azp(&claims_with_azp(Some("attacker")), &allowed).is_err());
    }

    #[test]
    fn verify_azp_rejection_redacts_claim_value_from_top_level() {
        // The top-level message reaches 401 bodies / WWW-Authenticate; the
        // claim value must live only in the source chain (server-side logs).
        let allowed = vec!["cli".to_string()];
        let err = verify_azp(&claims_with_azp(Some("secret-party")), &allowed).unwrap_err();
        assert_eq!(err.to_string(), "unauthorized azp");
        assert!(format!("{err:#}").contains("secret-party"));
    }

    #[test]
    fn verify_azp_rejects_missing_claim_when_required() {
        let allowed = vec!["cli".to_string()];
        assert!(verify_azp(&claims_with_azp(None), &allowed).is_err());
    }

    // ── jwt_error_message mapping ─────────────────────────────────────────
    //
    // The 401 the caller sees is only as useful as this mapping, so pin each
    // ErrorKind -> message edge directly (minting real expired/wrong-aud JWTs
    // is heavy; the mapping fn is the load-bearing piece).

    fn jwt_err(kind: JwtErrorKind) -> JwtError {
        jsonwebtoken::errors::new_error(kind)
    }

    #[test]
    fn jwt_error_message_maps_known_kinds_to_specific_reasons() {
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::ExpiredSignature)),
            "token expired"
        );
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::InvalidAudience)),
            "token audience mismatch"
        );
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::InvalidIssuer)),
            "token issuer mismatch"
        );
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::ImmatureSignature)),
            "token not yet valid"
        );
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::InvalidSignature)),
            "token signature invalid"
        );
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::InvalidAlgorithm)),
            "signing algorithm not allowed"
        );
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::MissingRequiredClaim("exp".into()))),
            "token missing required claim"
        );
    }

    #[test]
    fn jwt_error_message_collapses_unknown_kinds_to_malformed() {
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::InvalidToken)),
            "malformed token"
        );
        assert_eq!(
            jwt_error_message(&jwt_err(JwtErrorKind::InvalidClaimFormat("exp".into()))),
            "malformed token"
        );
    }

    #[test]
    fn jwt_error_message_is_redaction_safe() {
        // The mapped reason is a fixed &'static str: it can never carry token
        // bytes or key material, even when the underlying kind embeds a claim
        // name.
        let msg = jwt_error_message(&jwt_err(JwtErrorKind::MissingRequiredClaim(
            "super-secret-claim".into(),
        )));
        assert!(!msg.contains("super-secret-claim"));
    }

    #[test]
    fn jwt_fail_reason_maps_kinds_and_stays_in_sync_with_message() {
        let cases = [
            (JwtErrorKind::ExpiredSignature, AuthFailReason::Expired),
            (
                JwtErrorKind::InvalidAudience,
                AuthFailReason::AudienceMismatch,
            ),
            (JwtErrorKind::InvalidIssuer, AuthFailReason::IssuerMismatch),
            (JwtErrorKind::ImmatureSignature, AuthFailReason::NotYetValid),
            (
                JwtErrorKind::InvalidSignature,
                AuthFailReason::InvalidSignature,
            ),
            (
                JwtErrorKind::InvalidAlgorithm,
                AuthFailReason::AlgorithmNotAllowed,
            ),
            (
                JwtErrorKind::MissingRequiredClaim("exp".into()),
                AuthFailReason::MissingRequiredClaim,
            ),
            (JwtErrorKind::InvalidToken, AuthFailReason::MalformedToken),
        ];
        for (kind, expected) in cases {
            let err = jwt_err(kind);
            assert_eq!(jwt_fail_reason(&err), expected);
            // The human message is single-sourced from the typed reason.
            assert_eq!(jwt_error_message(&err), expected.message());
        }
    }

    #[test]
    fn with_leeway_overrides_the_default() {
        let mgr = JwksManager::new();
        assert_eq!(mgr.leeway, DEFAULT_JWT_LEEWAY);
        let tightened = JwksManager::new().with_leeway(Duration::from_secs(5));
        assert_eq!(tightened.leeway, Duration::from_secs(5));
        let disabled = JwksManager::new().with_leeway(Duration::ZERO);
        assert_eq!(disabled.leeway, Duration::ZERO);
    }
}
