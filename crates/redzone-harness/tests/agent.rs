#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use redzone_harness::{
    AgentOptions, HarnessCompileOptions, HarnessOptions, OracleOptions, synthesize_with_llm,
};
use redzone_llm::{LlmApiKind, LlmConfig};
use redzone_surface::{EntryPoint, EntryShape, Refusal, SurfaceReport};

const BROKEN: &str =
    "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { syntax error }";
const NOOP: &str = "#include <stdint.h>\n#include <stddef.h>\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { (void)data; (void)size; return 0; }\n";
const VALID: &str = "#include <stdint.h>\n#include <stddef.h>\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n    if (size == 1) { return data[0] == 'A'; }\n    if (size == 2) { volatile int a = 0; if (data[0]) a++; if (data[1]) a++; return a; }\n    if (size >= 3) { volatile int a = 0; for (size_t i = 0; i < size; i++) { a += data[i]; } return a; }\n    return 0;\n}\n";

fn spawn_mock(candidates: Vec<&str>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint = format!("http://{address}");
    let candidates: Vec<String> = candidates.into_iter().map(ToOwned::to_owned).collect();
    let handle = thread::spawn(move || {
        for candidate in candidates {
            let (mut stream, _) = listener.accept().unwrap();
            read_request(&mut stream);
            let payload = serde_json::json!({
                "choices": [{"delta": {"content": candidate}}]
            });
            let body = format!("data: {payload}\n\ndata: [DONE]\n\n");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });
    (endpoint, handle)
}

fn read_request(stream: &mut TcpStream) {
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
                if let Some(header_end) =
                    request.windows(4).position(|window| window == b"\r\n\r\n")
                {
                    let headers = String::from_utf8_lossy(&request[..header_end]);
                    let length = headers.lines().find_map(|line| {
                        line.strip_prefix("Content-Length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    });
                    let body_len = request.len().saturating_sub(header_end + 4);
                    if length.is_none_or(|length| body_len >= length) {
                        break;
                    }
                }
            }
        }
    }
}

fn entry(root: &std::path::Path) -> EntryPoint {
    EntryPoint {
        name: "agent_target".to_owned(),
        file: root.join("target.c"),
        line: 1,
        column: 1,
        signature: "int agent_target(const unsigned char *data, size_t size);".to_owned(),
        return_type: "int".to_owned(),
        shape: EntryShape::DirectBuffer,
        params: Vec::new(),
        opaque_type: None,
        producer: None,
        cleanup: None,
        return_cleanup: None,
        output_cleanup: None,
        aux_producers: Vec::new(),
        callback: None,
        consumer: None,
        complexity: 0,
        score: 0.0,
        rank: 1,
        refusal: Some(Refusal::UnsupportedShape),
        public: true,
        git_diff_boost: false,
        transitive_complexity: 0.0,
        reachable_functions: 1,
        reachable_sinks: 0,
        reasons: Vec::new(),
    }
}

#[test]
fn mocked_multi_iteration_agentic_loop_reaches_a_verified_harness() {
    let root = tempfile::tempdir().unwrap();
    let header = root.path().join("target.h");
    std::fs::write(
        &header,
        "#include <stddef.h>\nint agent_target(const unsigned char *data, size_t size);\n",
    )
    .unwrap();
    let seeds = root.path().join("seeds");
    std::fs::create_dir_all(&seeds).unwrap();
    std::fs::write(seeds.join("a"), b"A").unwrap();
    std::fs::write(seeds.join("bb"), b"BB").unwrap();
    std::fs::write(seeds.join("ccc"), b"CCC").unwrap();

    let (endpoint, handle) = spawn_mock(vec![BROKEN, NOOP, VALID]);
    let mut compile = HarnessCompileOptions::new(root.path().join("accepted.harness"));
    compile.include_dirs = vec![root.path().to_path_buf()];
    let mut oracle = OracleOptions::new(&seeds);
    oracle
        .env
        .push(("AFL_SKIP_CPUFREQ".to_owned(), "1".to_owned()));
    oracle.env.push((
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned(),
        "1".to_owned(),
    ));
    let options = AgentOptions {
        harness: HarnessOptions::new(&header),
        compile,
        oracle,
        llm: LlmConfig {
            endpoint,
            model: "mock".to_owned(),
            api: LlmApiKind::OpenAiCompatible,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(5),
            allow_remote: false,
            api_key: None,
        },
        max_iters: 3,
        out: root.path().join("accepted.c"),
    };
    let surface = SurfaceReport {
        entries: vec![entry(root.path())],
        diagnostics: Vec::new(),
        compile_commands: None,
        trusted: false,
        public_header: Some(header.clone()),
        public_functions: vec!["agent_target".to_owned()],
        notices: Vec::new(),
        call_graph: redzone_surface::CallGraph::default(),
        type_snippets: BTreeMap::new(),
    };
    let report = synthesize_with_llm(&entry(root.path()), root.path(), &surface, &options).unwrap();
    assert!(report.accepted, "{report:#?}");
    assert_eq!(report.iterations, 3);
    assert_eq!(report.oracles.len(), 5);
    assert_eq!(report.coverage.len(), 3);
    assert!(report.out.unwrap().is_file());
    assert!(
        report
            .attempts
            .iter()
            .any(|attempt| attempt.iteration == 1 && attempt.oracles.is_empty())
    );
    assert!(report.attempts.iter().any(|attempt| {
        attempt.iteration == 2 && attempt.oracles.iter().any(|oracle| !oracle.passed)
    }));
    handle.join().unwrap();
}
