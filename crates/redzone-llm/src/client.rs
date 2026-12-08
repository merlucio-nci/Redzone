use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::LlmError;

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmApiKind {
    Auto,

    Ollama,

    OpenAiCompatible,
}

impl LlmApiKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ollama => "ollama",
            Self::OpenAiCompatible => "openai-compatible",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmConfig {
    pub endpoint: String,

    pub model: String,

    pub api: LlmApiKind,

    pub connect_timeout: Duration,

    pub request_timeout: Duration,

    pub allow_remote: bool,

    pub api_key: Option<String>,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            endpoint: "http://127.0.0.1:11434".to_owned(),
            model: "qwen2.5-coder:3b".to_owned(),
            api: LlmApiKind::Auto,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(180),
            allow_remote: false,
            api_key: None,
        }
    }
}

impl LlmConfig {
    pub fn validate(&self) -> Result<(), LlmError> {
        parse_endpoint(&self.endpoint, self.allow_remote)?;
        if self.model.trim().is_empty() {
            return Err(LlmError::InvalidEndpoint {
                endpoint: self.endpoint.clone(),
                reason: "model name is empty".to_owned(),
            });
        }
        if let Some(api_key) = &self.api_key {
            validate_header_value(api_key, "REDZONE_LLM_API_KEY")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmStatus {
    pub available: bool,

    pub endpoint: String,

    pub api: LlmApiKind,

    pub model: String,

    pub model_installed: bool,

    pub models: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub model: String,

    pub prompt: String,

    pub text: String,

    pub requires_oracle: bool,

    pub applied: bool,

    pub gate: String,
}

#[derive(Debug, Clone)]
pub struct LlmClient {
    config: LlmConfig,
}

struct Endpoint {
    host_port: String,
    base_path: String,
    resolved: Vec<SocketAddr>,
}

impl LlmClient {
    pub fn new(mut config: LlmConfig) -> Result<Self, LlmError> {
        if config.api_key.is_none() {
            config.api_key = std::env::var("REDZONE_LLM_API_KEY").ok();
        }
        config.validate()?;
        parse_endpoint(&config.endpoint, config.allow_remote)?;
        Ok(Self { config })
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.config.endpoint
    }

    #[must_use]
    pub fn model(&self) -> &str {
        &self.config.model
    }

    pub fn check(&self) -> Result<LlmStatus, LlmError> {
        match self.config.api {
            LlmApiKind::Auto => match self.check_ollama() {
                Ok(status) => Ok(status),
                Err(_) => self.check_openai(),
            },
            LlmApiKind::Ollama => self.check_ollama(),
            LlmApiKind::OpenAiCompatible => self.check_openai(),
        }
    }

    pub fn ask(&self, prompt: &str) -> Result<Proposal, LlmError> {
        let api = if self.config.api == LlmApiKind::Auto {
            self.check()?.api
        } else {
            self.config.api
        };
        let text = match api {
            LlmApiKind::Ollama | LlmApiKind::Auto => self.ask_ollama(prompt)?,
            LlmApiKind::OpenAiCompatible => self.ask_openai(prompt)?,
        };
        if text.trim().is_empty() {
            return Err(LlmError::Response {
                endpoint: self.config.endpoint.clone(),
                reason: "the model returned an empty response".to_owned(),
            });
        }
        Ok(Proposal {
            model: self.config.model.clone(),
            prompt: prompt.to_owned(),
            text,
            requires_oracle: true,
            applied: false,
            gate: "Proposal only. It must compile and pass all five redzone oracles before use."
                .to_owned(),
        })
    }

    fn check_ollama(&self) -> Result<LlmStatus, LlmError> {
        let (_, body) = self.request_raw("GET", &self.ollama_path("/tags"), None)?;
        let value: Value = serde_json::from_str(&body).map_err(|error| LlmError::Response {
            endpoint: self.config.endpoint.clone(),
            reason: error.to_string(),
        })?;
        let models = parse_ollama_models(&self.config.endpoint, &value)?;
        let model_installed = models.iter().any(|name| {
            name == &self.config.model || name.starts_with(&format!("{}-", self.config.model))
        });
        Ok(LlmStatus {
            available: true,
            endpoint: self.config.endpoint.clone(),
            api: LlmApiKind::Ollama,
            model: self.config.model.clone(),
            model_installed,
            models,
        })
    }

    fn check_openai(&self) -> Result<LlmStatus, LlmError> {
        let (_, body) = self.request_raw("GET", &self.openai_path("/models"), None)?;
        let value: Value = serde_json::from_str(&body).map_err(|error| LlmError::Response {
            endpoint: self.config.endpoint.clone(),
            reason: error.to_string(),
        })?;
        let models = parse_openai_models(&self.config.endpoint, &value)?;
        let model_installed =
            models.is_empty() || models.iter().any(|name| name == &self.config.model);
        Ok(LlmStatus {
            available: true,
            endpoint: self.config.endpoint.clone(),
            api: LlmApiKind::OpenAiCompatible,
            model: self.config.model.clone(),
            model_installed,
            models,
        })
    }

    fn ask_ollama(&self, prompt: &str) -> Result<String, LlmError> {
        let status = self.check_ollama()?;
        if !status.model_installed {
            return Err(LlmError::ModelMissing {
                endpoint: self.config.endpoint.clone(),
                model: self.config.model.clone(),
            });
        }
        let body = json!({
            "model": self.config.model,
            "prompt": prompt,
            "stream": true,
        });
        let (_, response) =
            self.request_raw("POST", &self.ollama_path("/generate"), Some(&body))?;
        let mut text = String::new();
        for line in response.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(line).map_err(|error| LlmError::Response {
                endpoint: self.config.endpoint.clone(),
                reason: format!("invalid Ollama NDJSON chunk: {error}"),
            })?;
            if let Some(chunk) = value.get("response").and_then(Value::as_str) {
                text.push_str(chunk);
            } else if let Some(chunk) = value
                .get("message")
                .and_then(|message| message.get("content"))
                .and_then(Value::as_str)
            {
                text.push_str(chunk);
            }
            if value.get("done").and_then(Value::as_bool) == Some(true) {
                break;
            }
        }
        Ok(text)
    }

    fn ask_openai(&self, prompt: &str) -> Result<String, LlmError> {
        let body = json!({
            "model": self.config.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": true,
        });
        let (_, response) =
            self.request_raw("POST", &self.openai_path("/chat/completions"), Some(&body))?;
        let mut text = String::new();
        for line in response.lines() {
            let Some(data) = line.trim().strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data == "[DONE]" {
                break;
            }
            if data.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(data).map_err(|error| LlmError::Response {
                endpoint: self.config.endpoint.clone(),
                reason: format!("invalid OpenAI SSE chunk: {error}"),
            })?;
            if let Some(chunk) = value
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|choices| choices.first())
                .and_then(|choice| choice.get("delta"))
                .and_then(|delta| delta.get("content"))
                .and_then(Value::as_str)
            {
                text.push_str(chunk);
            } else if let Some(chunk) = value
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|choices| choices.first())
                .and_then(|choice| choice.get("message"))
                .and_then(|message| message.get("content"))
                .and_then(Value::as_str)
            {
                text.push_str(chunk);
            }
        }
        Ok(text)
    }

    fn request_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, String), LlmError> {
        validate_request_path(path)?;
        let endpoint = parse_endpoint(&self.config.endpoint, self.config.allow_remote)?;
        let payload =
            body.map(serde_json::to_vec)
                .transpose()
                .map_err(|error| LlmError::Response {
                    endpoint: self.config.endpoint.clone(),
                    reason: error.to_string(),
                })?;
        let mut stream = connect(
            &endpoint.resolved,
            self.config.allow_remote,
            self.config.connect_timeout,
        )?;
        stream
            .set_read_timeout(Some(self.config.request_timeout))
            .map_err(|source| LlmError::Transport {
                endpoint: self.config.endpoint.clone(),
                source,
            })?;
        stream
            .set_write_timeout(Some(self.config.request_timeout))
            .map_err(|source| LlmError::Transport {
                endpoint: self.config.endpoint.clone(),
                source,
            })?;

        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\
             Content-Type: application/json\r\nAccept: application/json\r\n",
            endpoint.host_port
        );
        if let Some(api_key) = &self.config.api_key {
            let _ = write!(request, "Authorization: Bearer {api_key}\r\n");
        }
        if let Some(payload) = &payload {
            let _ = write!(request, "Content-Length: {}\r\n\r\n", payload.len());
        } else {
            request.push_str("Content-Length: 0\r\n\r\n");
        }
        stream
            .write_all(request.as_bytes())
            .and_then(|()| {
                if let Some(payload) = &payload {
                    stream.write_all(payload)
                } else {
                    Ok(())
                }
            })
            .map_err(|source| LlmError::Transport {
                endpoint: self.config.endpoint.clone(),
                source,
            })?;

        let mut response = Vec::new();
        stream
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut response)
            .map_err(|source| LlmError::Transport {
                endpoint: self.config.endpoint.clone(),
                source,
            })?;
        if response.len() > MAX_RESPONSE_BYTES {
            return Err(LlmError::Response {
                endpoint: self.config.endpoint.clone(),
                reason: format!("response exceeded {MAX_RESPONSE_BYTES} bytes"),
            });
        }
        let (status, body) = parse_http_response(&self.config.endpoint, &response)?;
        if !(200..300).contains(&status) {
            return Err(LlmError::Http {
                endpoint: self.config.endpoint.clone(),
                status,
                body: body.chars().take(400).collect(),
            });
        }
        Ok((status, body))
    }

    fn ollama_path(&self, suffix: &str) -> String {
        let endpoint = parse_endpoint(&self.config.endpoint, self.config.allow_remote)
            .unwrap_or_else(|_| Endpoint {
                host_port: String::new(),
                base_path: String::new(),
                resolved: Vec::new(),
            });
        if endpoint.base_path.is_empty() {
            format!("/api{suffix}")
        } else {
            format!("{}/api{suffix}", endpoint.base_path)
        }
    }

    fn openai_path(&self, suffix: &str) -> String {
        let endpoint = parse_endpoint(&self.config.endpoint, self.config.allow_remote)
            .unwrap_or_else(|_| Endpoint {
                host_port: String::new(),
                base_path: String::new(),
                resolved: Vec::new(),
            });
        if endpoint.base_path.ends_with("/v1") {
            format!("{}{suffix}", endpoint.base_path)
        } else if endpoint.base_path.is_empty() {
            format!("/v1{suffix}")
        } else {
            format!("{}/v1{suffix}", endpoint.base_path)
        }
    }
}

fn parse_endpoint(endpoint: &str, allow_remote: bool) -> Result<Endpoint, LlmError> {
    if endpoint.is_empty()
        || endpoint
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(LlmError::InvalidEndpoint {
            endpoint: endpoint.to_owned(),
            reason: "endpoint is empty or contains control characters".to_owned(),
        });
    }
    let Some(rest) = endpoint.strip_prefix("http://") else {
        return Err(LlmError::InvalidEndpoint {
            endpoint: endpoint.to_owned(),
            reason: "only http:// endpoints are accepted".to_owned(),
        });
    };
    let (authority, base_path) = rest
        .split_once('/')
        .map_or((rest, String::new()), |(authority, path)| {
            (authority, format!("/{path}"))
        });
    if authority.is_empty() || authority.contains('@') || authority.contains('?') {
        return Err(LlmError::InvalidEndpoint {
            endpoint: endpoint.to_owned(),
            reason: "missing or malformed host".to_owned(),
        });
    }
    let host = endpoint_host(authority)?;
    if !allow_remote && !matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1") {
        return Err(LlmError::NonLoopbackEndpoint {
            endpoint: endpoint.to_owned(),
        });
    }
    if allow_remote {
        validate_header_value(&host, "endpoint host")?;
    }
    let addresses = authority
        .to_socket_addrs()
        .map_err(|source| LlmError::Transport {
            endpoint: endpoint.to_owned(),
            source,
        })?
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(LlmError::InvalidEndpoint {
            endpoint: endpoint.to_owned(),
            reason: "host did not resolve to any address".to_owned(),
        });
    }
    if !allow_remote && addresses.iter().any(|address| !address.ip().is_loopback()) {
        return Err(LlmError::NonLoopbackEndpoint {
            endpoint: endpoint.to_owned(),
        });
    }
    let base_path = base_path.trim_end_matches('/').to_owned();
    Ok(Endpoint {
        host_port: authority.to_owned(),
        base_path,
        resolved: addresses,
    })
}

fn endpoint_host(authority: &str) -> Result<String, LlmError> {
    if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(LlmError::InvalidEndpoint {
                endpoint: authority.to_owned(),
                reason: "unterminated IPv6 host".to_owned(),
            });
        };
        let host = &authority[..=end];
        let suffix = &authority[end + 1..];
        if !suffix.is_empty() && !valid_port_suffix(suffix) {
            return Err(LlmError::InvalidEndpoint {
                endpoint: authority.to_owned(),
                reason: "invalid IPv6 port".to_owned(),
            });
        }
        return Ok(host.to_owned());
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if port.is_empty() || !port.chars().all(|character| character.is_ascii_digit()) {
            return Err(LlmError::InvalidEndpoint {
                endpoint: authority.to_owned(),
                reason: "invalid port".to_owned(),
            });
        }
        if host.is_empty() {
            return Err(LlmError::InvalidEndpoint {
                endpoint: authority.to_owned(),
                reason: "missing host".to_owned(),
            });
        }
        return Ok(host.to_owned());
    }
    Ok(authority.to_owned())
}

fn valid_port_suffix(suffix: &str) -> bool {
    suffix.strip_prefix(':').is_some_and(|port| {
        !port.is_empty() && port.chars().all(|character| character.is_ascii_digit())
    })
}

fn validate_header_value(value: &str, label: &str) -> Result<(), LlmError> {
    if value
        .chars()
        .any(|character| matches!(character, '\r' | '\n' | '\0') || character.is_control())
    {
        return Err(LlmError::InvalidHeader {
            label: label.to_owned(),
        });
    }
    Ok(())
}

fn validate_request_path(path: &str) -> Result<(), LlmError> {
    if !path.starts_with('/')
        || path
            .chars()
            .any(|character| matches!(character, '\r' | '\n' | '\0') || character.is_control())
    {
        return Err(LlmError::InvalidEndpoint {
            endpoint: path.to_owned(),
            reason: "request path must start with `/` and contain no control characters".to_owned(),
        });
    }
    Ok(())
}

fn connect(
    addresses: &[SocketAddr],
    allow_remote: bool,
    timeout: Duration,
) -> Result<TcpStream, LlmError> {
    if !allow_remote && addresses.iter().any(|address| !address.ip().is_loopback()) {
        return Err(LlmError::NonLoopbackEndpoint {
            endpoint: addresses
                .first()
                .map_or_else(|| "unknown".to_owned(), SocketAddr::to_string),
        });
    }
    let mut last = None;
    for address in addresses {
        match TcpStream::connect_timeout(address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(LlmError::Transport {
        endpoint: addresses
            .first()
            .map_or_else(|| "unknown".to_owned(), SocketAddr::to_string),
        source: last.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no resolved addresses",
            )
        }),
    })
}

fn parse_ollama_models(endpoint: &str, value: &Value) -> Result<Vec<String>, LlmError> {
    let models = value
        .get("models")
        .and_then(Value::as_array)
        .ok_or_else(|| LlmError::Response {
            endpoint: endpoint.to_owned(),
            reason: "missing `models` array".to_owned(),
        })?;
    let mut names = Vec::new();
    for model in models {
        if let Some(name) = model.get("name").and_then(Value::as_str) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

fn parse_openai_models(endpoint: &str, value: &Value) -> Result<Vec<String>, LlmError> {
    let models = value
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| LlmError::Response {
            endpoint: endpoint.to_owned(),
            reason: "missing `data` array".to_owned(),
        })?;
    let mut names = Vec::new();
    for model in models {
        if let Some(name) = model.get("id").and_then(Value::as_str) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

fn parse_http_response(endpoint: &str, response: &[u8]) -> Result<(u16, String), LlmError> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| LlmError::Response {
            endpoint: endpoint.to_owned(),
            reason: "missing HTTP header terminator".to_owned(),
        })?;
    let headers = String::from_utf8_lossy(&response[..split]);
    let body = &response[split + 4..];
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| LlmError::Response {
            endpoint: endpoint.to_owned(),
            reason: "missing HTTP status code".to_owned(),
        })?;
    let chunked = headers.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:")
            && line.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        decode_chunked(endpoint, body)?
    } else {
        String::from_utf8_lossy(body).into_owned()
    };
    Ok((status, body))
}

fn decode_chunked(endpoint: &str, body: &[u8]) -> Result<String, LlmError> {
    let mut output = Vec::new();
    let mut rest = body;
    loop {
        let Some(line_end) = rest.windows(2).position(|window| window == b"\r\n") else {
            return Err(LlmError::Response {
                endpoint: endpoint.to_owned(),
                reason: "truncated chunk header".to_owned(),
            });
        };
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|error| LlmError::Response {
                endpoint: endpoint.to_owned(),
                reason: format!("invalid chunk size: {error}"),
            })?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size + 2 {
            return Err(LlmError::Response {
                endpoint: endpoint.to_owned(),
                reason: "truncated chunk body".to_owned(),
            });
        }
        output.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
    Ok(String::from_utf8_lossy(&output).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_endpoints() {
        for endpoint in [
            "https://api.example.com",
            "http://10.0.0.1:11434",
            "http://example.com:11434",
        ] {
            let error = LlmClient::new(LlmConfig {
                endpoint: endpoint.to_owned(),
                ..LlmConfig::default()
            })
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    LlmError::NonLoopbackEndpoint { .. } | LlmError::InvalidEndpoint { .. }
                ),
                "unexpected error for {endpoint}: {error:?}"
            );
        }
    }

    #[test]
    fn accepts_loopback_endpoints() {
        for endpoint in [
            "http://127.0.0.1:11434",
            "http://localhost:11434",
            "http://[::1]:11434",
        ] {
            LlmClient::new(LlmConfig {
                endpoint: endpoint.to_owned(),
                ..LlmConfig::default()
            })
            .unwrap();
        }
    }

    #[test]
    fn remote_endpoints_require_explicit_opt_in_and_http() {
        LlmClient::new(LlmConfig {
            endpoint: "http://10.0.0.5:8000/v1".to_owned(),
            allow_remote: true,
            ..LlmConfig::default()
        })
        .unwrap();
        assert!(
            LlmClient::new(LlmConfig {
                endpoint: "https://10.0.0.5:8000/v1".to_owned(),
                allow_remote: true,
                ..LlmConfig::default()
            })
            .is_err()
        );
    }

    #[test]
    fn rejects_crlf_in_endpoint_and_api_key() {
        for endpoint in [
            "http://127.0.0.1:11434\r\nX-Evil: 1",
            "http://127.0.0.1:11434\n",
        ] {
            assert!(
                LlmClient::new(LlmConfig {
                    endpoint: endpoint.to_owned(),
                    ..LlmConfig::default()
                })
                .is_err()
            );
        }
        assert!(
            LlmClient::new(LlmConfig {
                endpoint: "http://127.0.0.1:11434".to_owned(),
                api_key: Some("token\r\nX-Evil: 1".to_owned()),
                ..LlmConfig::default()
            })
            .is_err()
        );
    }

    #[test]
    fn openai_paths_do_not_double_v1() {
        let base = LlmClient::new(LlmConfig {
            endpoint: "http://127.0.0.1:8000".to_owned(),
            ..LlmConfig::default()
        })
        .unwrap();
        assert_eq!(base.openai_path("/models"), "/v1/models");
        let versioned = LlmClient::new(LlmConfig {
            endpoint: "http://127.0.0.1:8000/v1".to_owned(),
            ..LlmConfig::default()
        })
        .unwrap();
        assert_eq!(versioned.openai_path("/models"), "/v1/models");
    }

    #[test]
    fn parses_ollama_and_openai_models() {
        let ollama: Value =
            serde_json::from_str(r#"{"models":[{"name":"a"},{"name":"b"}]}"#).unwrap();
        assert_eq!(parse_ollama_models("x", &ollama).unwrap(), vec!["a", "b"]);
        let openai: Value = serde_json::from_str(r#"{"data":[{"id":"c"},{"id":"d"}]}"#).unwrap();
        assert_eq!(parse_openai_models("x", &openai).unwrap(), vec!["c", "d"]);
    }

    #[test]
    fn parses_chunked_responses() {
        let body = b"4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(decode_chunked("x", body).unwrap(), "{\"a\":1}");
    }

    #[test]
    fn request_paths_reject_control_characters() {
        assert!(validate_request_path("/api/tags").is_ok());
        assert!(validate_request_path("/api/tags\r\nX-Evil: 1").is_err());
        assert!(validate_request_path("api/tags").is_err());
    }
}
