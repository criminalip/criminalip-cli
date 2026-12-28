//! Each case runs in its own temporary directory, so the relative data directory below is the
//! case's own. Nothing listens at the address and the key is not real, so a case that did try CIP
//! would fail instead of spending credits.

#[test]
fn offline_cases() {
    // trycmd's own defaults (`TestCases::env`) override a case's `env.add`, so the defaults go in
    // the environment the cases inherit, where a case's own value still wins.
    // SAFETY: this binary's only test sets them before trycmd starts its threads.
    unsafe {
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("CIP_") {
                std::env::remove_var(name);
            }
        }
        std::env::set_var("CIP_BASE_URL", "http://127.0.0.1:9");
        std::env::set_var("CIP_API_KEY", "testkey-0123456789abcdef");
        std::env::set_var("CIP_DATA_DIR", "cip-data");
        // A case that stores a key keeps it in its own folder, not in the keychain of the machine.
        std::env::set_var("CIP_CREDENTIAL_STORE", "file");
        // A login that reaches the browser stops at this issuer, so no case opens a browser.
        std::env::set_var("CIP_OAUTH_ISSUER", "no-browser-in-tests");
        // Nothing listens there, so no case reads the real releases.
        std::env::set_var("CIP_RELEASES_URL", "http://127.0.0.1:9");
        std::env::set_var("NO_COLOR", "1");
        std::env::remove_var("FORCE_COLOR");
    }
    let cases = trycmd::TestCases::new();
    cases.case("tests/cmd/*.toml");
    // A release build ignores CIP_OAUTH_ISSUER and CIP_RELEASES_URL, so the login would wait for a
    // real browser and the check would read the real releases.
    if !cfg!(debug_assertions) {
        cases.skip("tests/cmd/example-001-auth.toml");
        cases.skip("tests/cmd/update-check-offline.toml");
    }
}
