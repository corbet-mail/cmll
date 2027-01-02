// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A scripted HTTP server on the loopback address: each test says what every request is answered.

use cmll::{Client, Login, Secret};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Request {
    pub path: String,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON request")
    }
}

pub enum Reply {
    Answer {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    },
    /// A body is announced longer than what comes before the connection closes.
    Cut(Vec<u8>),
    /// The connection is closed without an answer.
    Drop,
    /// Nothing is said for this long.
    Stall(Duration),
    /// An answer that never ends.
    Endless,
    /// An event stream: each text after its pause, then open and silent for `hold`.
    Events {
        parts: Vec<(Duration, String)>,
        hold: Duration,
    },
}

pub fn status(status: u16) -> Reply {
    Reply::Answer {
        status,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

pub fn header(status: u16, name: &'static str, value: impl Into<String>) -> Reply {
    Reply::Answer {
        status,
        headers: vec![(name, value.into())],
        body: Vec::new(),
    }
}

pub fn body(body: impl Into<Vec<u8>>) -> Reply {
    Reply::Answer {
        status: 200,
        headers: Vec::new(),
        body: body.into(),
    }
}

pub fn reply(value: Value) -> Reply {
    body(value.to_string())
}

/// The answer to a method call request: one `[name, args, id]` for each call, as `answer` gives it.
pub fn methods(
    request: &Request,
    mut answer: impl FnMut(&str, &Value) -> (String, Value),
) -> Reply {
    let calls = request.json()["methodCalls"].as_array().unwrap().clone();
    let out: Vec<Value> = calls
        .iter()
        .map(|c| {
            let (name, args) = answer(c[0].as_str().unwrap(), &c[1]);
            json!([name, args, c[2]])
        })
        .collect();
    reply(json!({ "methodResponses": out, "sessionState": "s" }))
}

pub fn session(base: &str, limits: Value) -> Value {
    let mut core = json!({"maxObjectsInGet": 500, "maxObjectsInSet": 500, "maxCallsInRequest": 16,
        "maxSizeRequest": 10_000_000, "maxSizeUpload": 1000});
    for (k, v) in limits.as_object().into_iter().flatten() {
        core[k] = v.clone();
    }
    json!({
        "capabilities": {"urn:ietf:params:jmap:core": core, "urn:ietf:params:jmap:mail": {}},
        "accounts": {
            "a1": {"name": "someone@example.org", "isPersonal": true, "isReadOnly": false,
                   "accountCapabilities": {"urn:ietf:params:jmap:mail": {}}},
            "a2": {"name": "shared@example.org", "isPersonal": false, "isReadOnly": true}
        },
        "apiUrl": format!("{base}/api/"),
        "downloadUrl": format!("{base}/dl/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}"),
        "uploadUrl": format!("{base}/up/{{accountId}}/"),
        "state": "s"
    })
}

pub struct Fake {
    pub url: String,
    seen: Arc<Mutex<Vec<Request>>>,
}

impl Fake {
    /// A server that answers every request with `handler`, which also gets the server's own address.
    pub fn new(handler: impl FnMut(&Request, &str) -> Reply + Send + 'static) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(Mutex::new(handler));
        let (log, base) = (seen.clone(), url.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (log, base, handler) = (log.clone(), base.clone(), handler.clone());
                std::thread::spawn(move || {
                    let mut stream = stream.unwrap();
                    let Some(request) = read(&stream) else { return };
                    log.lock().unwrap().push(request.clone());
                    let reply = handler.lock().unwrap()(&request, &base);
                    match reply {
                        Reply::Drop => {}
                        Reply::Cut(body) => {
                            let head = format!(
                                "HTTP/1.1 200 X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                                body.len() + 100
                            );
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(&body);
                        }
                        Reply::Stall(time) => std::thread::sleep(time),
                        Reply::Endless => {
                            let _ =
                                stream.write_all(b"HTTP/1.1 200 X\r\nConnection: close\r\n\r\n");
                            while stream.write_all(&[b' '; 8192]).is_ok() {}
                        }
                        Reply::Events { parts, hold } => {
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 X\r\nConnection: close\r\n\
                                  Content-Type: text/event-stream\r\n\r\n",
                            );
                            for (pause, text) in parts {
                                std::thread::sleep(pause);
                                let _ = stream.write_all(text.as_bytes());
                            }
                            std::thread::sleep(hold);
                        }
                        Reply::Answer {
                            status,
                            headers,
                            body,
                        } => {
                            let mut head = format!(
                                "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n",
                                body.len()
                            );
                            for (n, v) in headers {
                                head += &format!("{n}: {v}\r\n");
                            }
                            head += "\r\n";
                            // The client may have gone already.
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(&body);
                        }
                    }
                });
            }
        });
        Fake { url, seen }
    }

    /// A server with the usual session at the discovery address; `handler` gets everything else.
    pub fn with_session(
        limits: Value,
        mut handler: impl FnMut(&Request) -> Reply + Send + 'static,
    ) -> Fake {
        Fake::new(move |request, base| {
            if request.path == "/.well-known/jmap" {
                reply(session(base, limits.clone()))
            } else {
                handler(request)
            }
        })
    }

    pub fn login(&self) -> Login {
        Login::basic(
            &self.url,
            "someone@example.org",
            Secret::new("hunter2-secret"),
        )
        .retry(2, Duration::from_millis(1))
    }

    pub fn client(&self) -> Client {
        Client::connect(&self.login()).expect("connect to the scripted server")
    }

    pub fn requests(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }

    /// The requests after the session one.
    pub fn api_requests(&self) -> Vec<Request> {
        self.requests()
            .into_iter()
            .filter(|r| r.path != "/.well-known/jmap")
            .collect()
    }
}

fn read(stream: &TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let path = parts.nth(1)?.to_owned();
    let mut headers = Vec::new();
    loop {
        line.clear();
        reader.read_line(&mut line).ok()?;
        let Some((name, value)) = line.trim_end().split_once(':') else {
            break;
        };
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    let length = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        path,
        headers,
        body,
    })
}
