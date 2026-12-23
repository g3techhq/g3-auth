set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

default:
    @just --list

setup:
    lefthook install

format:
    cargo fmt --all
    cargo fmt --manifest-path macros/Cargo.toml

format-check:
    cargo fmt --all -- --check
    cargo fmt --manifest-path macros/Cargo.toml -- --check

check:
    cargo check
    cargo check --features server
    cargo check --features "server google apple rate-limit"
    cargo check --features email
    cargo check --features "mobile desktop"
    cargo check --features record-id
    cargo check --target wasm32-unknown-unknown
    cargo check --target wasm32-unknown-unknown --features "google apple record-id"
    cargo check --manifest-path macros/Cargo.toml

# The iOS buttons, which no other target compiles. Needs a Mac and the
# aarch64-apple-ios-sim target.
check-ios:
    cargo clippy --no-deps --target aarch64-apple-ios-sim --features "google apple mobile record-id" -- -D warnings

lint:
    cargo clippy --all-targets --no-deps --features server
    cargo clippy --manifest-path macros/Cargo.toml --all-targets --no-deps

lint-strict:
    cargo clippy --all-targets --no-deps --features "server google apple rate-limit email" -- -D warnings
    cargo clippy --no-deps --target wasm32-unknown-unknown --features "google apple record-id" -- -D warnings
    cargo clippy --manifest-path macros/Cargo.toml --all-targets --no-deps -- -D warnings

test:
    cargo nextest run --features "server google apple rate-limit email"
    # The session client, then without the debug build's certificate exception.
    cargo nextest run --features desktop native_jar
    cargo nextest run --features desktop native_jar --config "profile.test.package.g3-auth.debug-assertions=false"
    cargo nextest run --manifest-path macros/Cargo.toml --no-tests pass
    cargo test --doc --features "server google apple rate-limit email"
    cargo test --doc --manifest-path macros/Cargo.toml

spell:
    typos

security:
    cargo deny check

pre-push: format-check check lint-strict test spell

quality: pre-push

package-check:
    cargo package --allow-dirty --manifest-path macros/Cargo.toml
    cargo package --allow-dirty --list

ci: quality security package-check

package:
    cargo package --manifest-path macros/Cargo.toml
    cargo package


# Readability rules inside RSX, checked without rewriting source.
style-check:
    node scripts/rust-style.mjs

style-report:
    node scripts/rust-style.mjs --report

style-test:
    node --test scripts/rust-style.test.mjs
