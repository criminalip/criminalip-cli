COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
EXE      = $(if $(filter Windows_NT,$(OS)),.exe,)
TARGETS  = x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-apple-darwin aarch64-apple-darwin x86_64-pc-windows-msvc
# build.rs reads these for `cip version`; the version itself comes from Cargo.toml
STAMP    = CIP_COMMIT=$(COMMIT) CIP_DATE=$(DATE)

.PHONY: build test lint check cross clean

build:
	$(STAMP) cargo build --locked --release
	mkdir -p dist && cp target/release/cip$(EXE) dist/cip$(EXE)

test:
	cargo test --locked

lint:
	cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings

# CI runs the same checks
check: lint test

# Needs cargo-zigbuild and zig (plus the macOS SDK for macOS), and cargo-xwin with clang, lld and
# llvm for Windows
cross:
	@for t in $(TARGETS); do \
		echo "building $$t"; ext=; build="cargo zigbuild"; \
		case $$t in *windows*) ext=.exe; build="cargo xwin build";; esac; \
		$(STAMP) $$build --locked --release --target $$t || exit 1; \
		mkdir -p dist && cp target/$$t/release/cip$$ext dist/cip_$$t$$ext; \
	done

clean:
	rm -rf dist
