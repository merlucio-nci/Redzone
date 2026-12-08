#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use redzone_llm::{LlmApiKind, LlmClient, LlmConfig};

fn spawn_server(responses: Vec<String>) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint = format!("http://{address}");
    let handle = thread::spawn(move || {
        let mut requests = Vec::new();
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            read_request(&mut stream, &mut requests);
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
        requests
    });
    (endpoint, handle)
}

fn read_request(stream: &mut TcpStream, requests: &mut Vec<String>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0_u8; 8192];
    let mut request = Vec::new();
    loop {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                request.extend_from_slice(&buffer[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let text = String::from_utf8_lossy(&request).into_owned();
                    if let Some(length) = content_length(&text) {
                        let header_end = request
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                            .unwrap()
                            + 4;
                        let body_len = request.len().saturating_sub(header_end);
                        if body_len >= length {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
        }
    }
    requests.push(String::from_utf8_lossy(&request).into_owned());
}

fn content_length(headers: &str) -> Option<usize> {
    headers.lines().find_map(|line| {
        line.strip_prefix("Content-Length:")
            .and_then(|value| value.trim().parse().ok())
    })
}

fn response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn check_reports_the_configured_model() {
    let tags = response(
        r#"{"models":[{"name":"test-model:latest"},{"name":"qwen2.5-coder:14b-instruct"}]}"#,
    );
    let (endpoint, handle) = spawn_server(vec![tags]);
    let client = LlmClient::new(LlmConfig {
        endpoint,
        model: "qwen2.5-coder:14b-instruct".to_owned(),
        api: LlmApiKind::Ollama,
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        ..LlmConfig::default()
    })
    .unwrap();
    let status = client.check().unwrap();
    assert!(status.available);
    assert!(status.model_installed);
    assert_eq!(status.models.len(), 2);
    let requests = handle.join().unwrap();
    assert!(requests[0].starts_with("GET /api/tags "));
}

#[test]
fn ask_returns_a_gated_proposal() {
    let tags = response(r#"{"models":[{"name":"test-model"}]}"#);
    let generated =
        response(r#"{"response":"int LLVMFuzzerTestOneInput(...) { return 0; }","done":true}"#);
    let (endpoint, handle) = spawn_server(vec![tags, generated]);
    let client = LlmClient::new(LlmConfig {
        endpoint,
        model: "test-model".to_owned(),
        api: LlmApiKind::Ollama,
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        ..LlmConfig::default()
    })
    .unwrap();
    let proposal = client.ask("write a harness").unwrap();
    assert!(proposal.requires_oracle);
    assert!(!proposal.applied);
    assert!(proposal.text.contains("LLVMFuzzerTestOneInput"));
    assert!(proposal.gate.contains("five redzone oracles"));
    let requests = handle.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("GET /api/tags "));
    assert!(requests[1].starts_with("POST /api/generate "));
    assert!(requests[1].contains("\"stream\":true"));
}

#[test]
fn missing_model_is_actionable() {
    let tags = response(r#"{"models":[{"name":"other-model"}]}"#);
    let (endpoint, handle) = spawn_server(vec![tags]);
    let client = LlmClient::new(LlmConfig {
        endpoint,
        model: "test-model".to_owned(),
        api: LlmApiKind::Ollama,
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        ..LlmConfig::default()
    })
    .unwrap();
    let error = client.ask("write a harness").unwrap_err();
    assert!(matches!(error, redzone_llm::LlmError::ModelMissing { .. }));
    let _ = handle.join();
}

#[test]
fn openai_streaming_parses_sse_chunks() {
    let stream = response(
        "data: {\"choices\":[{\"delta\":{\"content\":\"int LLVMFuzzerTestOneInput\"}}]}\n\n\
         data: {\"choices\":[{\"delta\":{\"content\":\"() { return 0; }\"}}]}\n\n\
         data: [DONE]\n\n",
    );
    let (endpoint, handle) = spawn_server(vec![stream]);
    let client = LlmClient::new(LlmConfig {
        endpoint,
        model: "test-model".to_owned(),
        api: LlmApiKind::OpenAiCompatible,
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        api_key: Some("test-token".to_owned()),
        ..LlmConfig::default()
    })
    .unwrap();
    let proposal = client.ask("write a harness").unwrap();
    assert!(proposal.text.contains("LLVMFuzzerTestOneInput"));
    assert!(proposal.text.contains("return 0"));
    let requests = handle.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("POST /v1/chat/completions "));
    assert!(requests[0].contains("Authorization: Bearer test-token"));
    assert!(requests[0].contains("\"stream\":true"));
}
