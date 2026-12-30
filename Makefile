.PHONY: build test clippy demo demo-local push-images

build:
	cargo build --workspace

test:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

demo: demo-local

demo-local:
	cargo test -p cordon-bench ecdsa_recovery -- --nocapture
	cargo run -p cordon-bench -- fence --local --requests 1000

push-images:
	./scripts/push-images.sh $(REGISTRY)
