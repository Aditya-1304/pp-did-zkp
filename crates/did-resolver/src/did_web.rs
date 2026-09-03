//! bounded did:web resolution
//!
//! production resolution uses https, refuses ip-literal did identifiers,
//! disables redirects and environment proxies, checks dns results against
//! private/internal ranges and pins the validated addresses into reqwest.
//!
//! explicit local test mode exists only for deterministic integration tests.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use domain_model::Did;

use percent_encoding::percent_decode_str;

use reqwest::{Client, redirect};

use tokio::net::lookup_host;

use url::{Host, Url};

use crate::{DidDocument, DidResolverError};

const DEFAULT_MAX_DID_DOCUMENT_BYTES: usize = 65_536;

const DEFAULT_CACHE_ENTRIES: usize = 64;

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(300);

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct DidWebResolverConfig {
    allow_http_test_mode: bool,
    max_response_bytes: usize,
    max_cache_entries: usize,
    cache_ttl: Duration,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl Default for DidWebResolverConfig {
    fn default() -> Self {
        Self {
            allow_http_test_mode: false,

            max_response_bytes: DEFAULT_MAX_DID_DOCUMENT_BYTES,

            max_cache_entries: DEFAULT_CACHE_ENTRIES,

            cache_ttl: DEFAULT_CACHE_TTL,

            connect_timeout: DEFAULT_CONNECT_TIMEOUT,

            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

impl DidWebResolverConfig {
    /// explicit local-only resolver configuration for deterministic tests.
    ///
    /// this mode permits http and non-public hosts. production code should use
    /// `Default`.
    pub fn local_test() -> Self {
        Self {
            allow_http_test_mode: true,

            connect_timeout: Duration::from_secs(2),

            request_timeout: Duration::from_secs(2),

            ..Self::default()
        }
    }

    pub fn with_max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;

        self
    }
}

#[derive(Debug)]
struct CachedDid {
    document: DidDocument,
    inserted_at: Instant,
}

#[derive(Clone)]
pub struct DidWebResolver {
    config: DidWebResolverConfig,

    cache: Arc<Mutex<BTreeMap<String, CachedDid>>>,
}

impl DidWebResolver {
    pub fn new(config: DidWebResolverConfig) -> Self {
        Self {
            config,

            cache: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// resolves one did:web document with bounded network and memory behavior.
    pub async fn resolve(&self, did: &Did) -> Result<DidDocument, DidResolverError> {
        if let Some(document) = self.cache_get(did.as_str())? {
            return Ok(document);
        }

        let target = DidWebTarget::parse(did, self.config.allow_http_test_mode)?;

        let client = self.build_client(&target).await?;

        let mut response = client
            .get(target.url.clone())
            .send()
            .await
            .map_err(|_| DidResolverError::ResolutionFailed)?;

        if !response.status().is_success() {
            return Err(DidResolverError::UnexpectedHttpStatus {
                status: response.status().as_u16(),
            });
        }

        if response
            .content_length()
            .is_some_and(|length| length > self.config.max_response_bytes as u64)
        {
            return Err(DidResolverError::DidDocumentTooLarge {
                limit: self.config.max_response_bytes,
            });
        }

        let mut body = Vec::new();

        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| DidResolverError::ResolutionFailed)?
        {
            if body.len().saturating_add(chunk.len()) > self.config.max_response_bytes {
                return Err(DidResolverError::DidDocumentTooLarge {
                    limit: self.config.max_response_bytes,
                });
            }

            body.extend_from_slice(&chunk);
        }

        let document = serde_json::from_slice::<DidDocument>(&body)
            .map_err(|_| DidResolverError::MalformedDidDocument)?;

        if document.id.as_str() != did.as_str() {
            return Err(DidResolverError::DidDocumentIdMismatch {
                expected: did.as_str().to_owned(),

                found: document.id.as_str().to_owned(),
            });
        }

        document.validate()?;

        self.cache_put(did.as_str(), document.clone())?;

        Ok(document)
    }

    async fn build_client(&self, target: &DidWebTarget) -> Result<Client, DidResolverError> {
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .connect_timeout(self.config.connect_timeout)
            .timeout(self.config.request_timeout)
            .user_agent("pp-did-zkp-did-web/1");

        if !self.config.allow_http_test_mode {
            builder = builder.https_only(true);
        }

        if target.host_is_ip {
            if !self.config.allow_http_test_mode {
                return Err(DidResolverError::IpAddressHostNotAllowed);
            }
        } else {
            let addresses = lookup_host((target.host.as_str(), target.port))
                .await
                .map_err(|_| DidResolverError::ResolutionFailed)?
                .collect::<Vec<_>>();

            if addresses.is_empty() {
                return Err(DidResolverError::ResolutionFailed);
            }

            if !self.config.allow_http_test_mode
                && addresses
                    .iter()
                    .any(|address| is_forbidden_network_address(address.ip()))
            {
                return Err(DidResolverError::PrivateNetworkTarget {
                    host: target.host.clone(),
                });
            }

            // dns is resolved once above, checked, then pinned into reqwest.
            // this prevents a second resolver lookup from silently rebinding
            // the same hostname to an internal address.
            builder = builder.resolve_to_addrs(&target.host, &addresses);
        }

        builder
            .build()
            .map_err(|_| DidResolverError::ResolutionFailed)
    }

    fn cache_get(&self, did: &str) -> Result<Option<DidDocument>, DidResolverError> {
        if self.config.max_cache_entries == 0 {
            return Ok(None);
        }

        let mut cache = self
            .cache
            .lock()
            .map_err(|_| DidResolverError::CacheUnavailable)?;

        if let Some(entry) = cache.get(did)
            && entry.inserted_at.elapsed() <= self.config.cache_ttl
        {
            return Ok(Some(entry.document.clone()));
        }

        cache.remove(did);

        Ok(None)
    }

    fn cache_put(&self, did: &str, document: DidDocument) -> Result<(), DidResolverError> {
        if self.config.max_cache_entries == 0 {
            return Ok(());
        }

        let mut cache = self
            .cache
            .lock()
            .map_err(|_| DidResolverError::CacheUnavailable)?;

        if cache.len() >= self.config.max_cache_entries && !cache.contains_key(did) {
            let oldest = cache
                .iter()
                .min_by(|left, right| left.1.inserted_at.cmp(&right.1.inserted_at))
                .map(|(key, _)| key.clone());

            if let Some(oldest) = oldest {
                cache.remove(&oldest);
            }
        }

        cache.insert(
            did.to_owned(),
            CachedDid {
                document,
                inserted_at: Instant::now(),
            },
        );

        Ok(())
    }
}

/// converts a production did:web identifier into its canonical https location.
pub fn did_web_url(did: &Did) -> Result<Url, DidResolverError> {
    Ok(DidWebTarget::parse(did, false)?.url)
}

struct DidWebTarget {
    url: Url,
    host: String,
    port: u16,
    host_is_ip: bool,
}

impl DidWebTarget {
    fn parse(did: &Did, allow_http_test_mode: bool) -> Result<Self, DidResolverError> {
        let value = did.as_str();

        let method_specific = value.strip_prefix("did:web:").ok_or_else(|| {
            DidResolverError::UnsupportedDidMethod {
                did: value.to_owned(),
            }
        })?;

        if method_specific.is_empty()
            || method_specific.contains('/')
            || method_specific.contains('?')
            || method_specific.contains('#')
        {
            return Err(DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            });
        }

        let mut parts = method_specific.split(':');

        let encoded_authority =
            parts
                .next()
                .ok_or_else(|| DidResolverError::InvalidDidWebIdentifier {
                    did: value.to_owned(),
                })?;

        let authority = decode_component(encoded_authority).map_err(|_| {
            DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            }
        })?;

        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('\\')
            || authority.contains('@')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('\0')
        {
            return Err(DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            });
        }

        let authority_probe = Url::parse(&format!("https://{authority}/")).map_err(|_| {
            DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            }
        })?;

        let probe_host =
            authority_probe
                .host()
                .ok_or_else(|| DidResolverError::InvalidDidWebIdentifier {
                    did: value.to_owned(),
                })?;

        match probe_host {
            Host::Ipv4(_) | Host::Ipv6(_) if !allow_http_test_mode => {
                return Err(DidResolverError::IpAddressHostNotAllowed);
            }

            Host::Domain(domain) if !allow_http_test_mode && !domain.contains('.') => {
                return Err(DidResolverError::InvalidDidWebIdentifier {
                    did: value.to_owned(),
                });
            }

            _ => {}
        }

        let path_segments = parts
            .map(decode_component)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            })?;

        if path_segments.iter().any(|segment| {
            segment.is_empty()
                || segment == "."
                || segment == ".."
                || segment.contains('/')
                || segment.contains('\\')
                || segment.contains('\0')
                || segment.trim() != segment
        }) {
            return Err(DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            });
        }

        let scheme = if allow_http_test_mode {
            "http"
        } else {
            "https"
        };

        let mut url = Url::parse(&format!("{scheme}://{authority}/")).map_err(|_| {
            DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            }
        })?;

        {
            let mut segments =
                url.path_segments_mut()
                    .map_err(|_| DidResolverError::InvalidDidWebIdentifier {
                        did: value.to_owned(),
                    })?;

            segments.clear();

            if path_segments.is_empty() {
                segments.push(".well-known");
            } else {
                for segment in &path_segments {
                    segments.push(segment);
                }
            }

            segments.push("did.json");
        }

        let host = url
            .host_str()
            .ok_or_else(|| DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            })?
            .to_owned();

        let host_is_ip = matches!(url.host(), Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)));

        let port = url.port_or_known_default().ok_or_else(|| {
            DidResolverError::InvalidDidWebIdentifier {
                did: value.to_owned(),
            }
        })?;

        Ok(Self {
            url,
            host,
            port,
            host_is_ip,
        })
    }
}

fn decode_component(value: &str) -> Result<String, ()> {
    validate_percent_encoding(value)?;

    let decoded = percent_decode_str(value)
        .decode_utf8()
        .map_err(|_| ())?
        .into_owned();

    if decoded.trim() != decoded {
        return Err(());
    }

    Ok(decoded)
}

fn validate_percent_encoding(value: &str) -> Result<(), ()> {
    let bytes = value.as_bytes();

    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(());
            }

            index += 3;
        } else {
            index += 1;
        }
    }

    Ok(())
}

fn is_forbidden_network_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => is_forbidden_ipv4(address),

        IpAddr::V6(address) => is_forbidden_ipv6(address),
    }
}

fn is_forbidden_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();

    address.is_unspecified()
        || address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || octets == [255, 255, 255, 255]
        || octets[0] == 0
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || octets[0] >= 240
}

fn is_forbidden_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }

    let segments = address.segments();

    address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use domain_model::{Did, VerificationMethodId};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use crate::{PublicKeyJwk, VerificationMethod, VerificationRelationshipEntry};

    #[test]
    fn bare_domain_uses_well_known_location() {
        let did = Did::new("did:web:example.com").unwrap();

        assert_eq!(
            did_web_url(&did,).unwrap().as_str(),
            "https://example.com/.well-known/did.json"
        );
    }

    #[test]
    fn path_did_uses_path_specific_did_json() {
        let did = Did::new("did:web:example.com:dids:university").unwrap();

        assert_eq!(
            did_web_url(&did,).unwrap().as_str(),
            "https://example.com/dids/university/did.json"
        );
    }

    #[test]
    fn encoded_port_is_decoded_only_for_authority() {
        let did = Did::new("did:web:example.com%3A3000:user:alice").unwrap();

        assert_eq!(
            did_web_url(&did,).unwrap().as_str(),
            "https://example.com:3000/user/alice/did.json"
        );
    }

    #[test]
    fn production_url_rejects_ip_literal() {
        let did = Did::new("did:web:127.0.0.1").unwrap();

        assert_eq!(
            did_web_url(&did,).unwrap_err(),
            DidResolverError::IpAddressHostNotAllowed
        );
    }

    #[tokio::test]
    async fn local_test_resolver_fetches_and_validates_document() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let port = listener.local_addr().unwrap().port();

        let did = Did::new(format!("did:web:127.0.0.1%3A{port}")).unwrap();

        let verification_method =
            VerificationMethodId::new(format!("{}#credential-definition-key", did)).unwrap();

        let document = DidDocument {
            id: did.clone(),

            verification_method: vec![VerificationMethod {
                id: verification_method.clone(),

                method_type: "JsonWebKey2020".to_owned(),

                controller: did.clone(),

                public_key_jwk: PublicKeyJwk {
                    kty: "OKP".to_owned(),

                    crv: "Ed25519".to_owned(),

                    x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                },
            }],

            authentication: vec![],

            assertion_method: vec![VerificationRelationshipEntry::Reference(
                verification_method.as_str().to_owned(),
            )],
        };

        let body = Arc::new(serde_json::to_vec(&document).unwrap());

        let response_body = Arc::clone(&body);

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();

            let mut request = [0_u8; 4096];

            let _ = stream.read(&mut request).await.unwrap();

            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );

            stream.write_all(headers.as_bytes()).await.unwrap();

            stream.write_all(response_body.as_slice()).await.unwrap();
        });

        let resolver = DidWebResolver::new(DidWebResolverConfig::local_test());

        let resolved = resolver.resolve(&did).await.unwrap();

        assert_eq!(resolved, document);
    }
}
