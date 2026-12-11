use std::{process::Command, thread, time::Duration};

use serde_json::{json, Value};
use tiny_http::{Method, Response, Server};

#[test]
fn receive_prints_a_qr_for_exactly_the_requested_amount() {
    let server = Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port().to_string();
    let uri = "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.00001000";
    let daemon = thread::spawn(move || {
        for payload in [uri, uri, "bitcoin:?amount=0.00002000"] {
            let mut request = server
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            assert_eq!(request.method(), &Method::Post);
            assert_eq!(request.url(), "/v1/receive");
            let body: Value = serde_json::from_reader(request.as_reader()).unwrap();
            assert_eq!(body, json!({ "amount_sats": 1000, "rail": "onchain" }));
            request
                .respond(Response::from_string(
                    json!({ "rail": "Onchain", "payload": payload }).to_string(),
                ))
                .unwrap();
        }
    });
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_satspath"))
            .args(["receive", "1000", "--rail", "onchain", "--port", &port])
            .args(extra)
            .output()
            .unwrap()
    };

    let terminal = run(&[]);
    assert!(terminal.status.success(), "{:?}", terminal.stderr);
    let terminal = String::from_utf8(terminal.stdout).unwrap();
    assert!(terminal.contains(uri));
    assert!(terminal.contains('█'));

    let json = run(&["--json"]);
    assert!(json.status.success(), "{:?}", json.stderr);
    let output: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(output["payload"], uri);

    let mismatched = run(&[]);
    assert!(!mismatched.status.success());
    assert!(mismatched.stdout.is_empty());
    assert!(String::from_utf8_lossy(&mismatched.stderr).contains("without the requested amount"));
    daemon.join().unwrap();
}
