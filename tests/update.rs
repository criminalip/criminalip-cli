//! `cip update` from the version check to the replaced program, against a stand-in release server
//! that only a development build reads.
#![cfg(all(unix, debug_assertions))]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

const NEW: &[u8] = b"#!/bin/sh\necho the new cip\n";

fn archive() -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    let mut header = tar::Header::new_gnu();
    header.set_size(NEW.len() as u64);
    header.set_mode(0o755);
    tar.append_data(&mut header, "cip", NEW).unwrap();
    tar.into_inner().unwrap().finish().unwrap()
}

fn release_server(latest: &'static str, summed: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = request.split(' ').nth(1).unwrap_or_default();
            let body = if path.ends_with(".tar.gz") {
                archive()
            } else if path.ends_with("/checksums.txt") {
                let sum = ring::digest::digest(&ring::digest::SHA256, &summed);
                let sum: String = sum.as_ref().iter().map(|b| format!("{b:02x}")).collect();
                let mut text = String::new();
                for os in ["linux", "darwin"] {
                    for arch in ["amd64", "arm64"] {
                        text.push_str(&format!("{sum}  cip_{latest}_{os}_{arch}.tar.gz\n"));
                    }
                }
                text.into_bytes()
            } else {
                format!(r#"{{"version":"v{latest}"}}"#).into_bytes()
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(&[head.as_bytes(), &body].concat());
        }
    });
    base
}

fn run(program: &Path, home: &Path, releases: &str, args: &[&str]) -> Output {
    // A strict umask must not take the bits off the new program.
    let mut command = Command::new("sh");
    command
        .args(["-c", "umask 077; exec \"$0\" \"$@\""])
        .arg(program);
    for name in ["ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        command.env_remove(name);
    }
    command
        .args(args)
        .env("HOME", home)
        .env("CIP_DATA_DIR", home.join("data"))
        .env("CIP_RELEASES_URL", releases)
        .output()
        .unwrap()
}

#[test]
fn only_a_newer_release_with_its_checksum_replaces_the_program() {
    let home = std::env::temp_dir().join(format!("cip-update-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let program = home.join(".local/bin/cip");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_cip"), &program).unwrap();
    let before = std::fs::read(&program).unwrap();
    let same = || std::fs::read(&program).unwrap() == before;

    let older = release_server("0.0.1", archive());
    let out = run(&program, &home, &older, &["update"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(same());

    let tampered = release_server("999.0.0", b"another file".to_vec());
    let out = run(&program, &home, &tampered, &["update"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(same());

    let newer = release_server("999.0.0", archive());
    let out = run(&program, &home, &newer, &["update"]);
    let told = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{told}");
    assert!(told.contains("checksum ok"), "{told}");
    let mode = std::fs::metadata(&program).unwrap().permissions();
    let mode = std::os::unix::fs::PermissionsExt::mode(&mode);
    assert_eq!(mode & 0o777, 0o755);
    let out = run(&program, &home, &newer, &[]);
    assert_eq!(out.stdout, b"the new cip\n");
    std::fs::remove_dir_all(&home).unwrap();
}
