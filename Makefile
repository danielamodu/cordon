.PHONY: verify-local test clippy fence-local bootstrap-live demo verify-live

## Run full $0 local verification (tests + clippy + 1,000-req concurrent fencing harness)
verify-local: test clippy fence-local

test:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

fence-local:
	cargo build --bin cordon-host --bin upstream-ledger
	cargo run -p cordon-bench -- fence --local --requests 1000

## One-command live bootstrap on a fresh Linux KVM host (preflight -> Virtax 0.1.28 -> build/push -> deploy -> smoke check)
bootstrap-live:
	bash ./scripts/bootstrap-live.sh

## Run the <=3-minute live demo on a configured Virtax 0.1.28 node
demo:
	bash ./scripts/live-video-demo.sh

## Run the full live AC1-AC8 + 1,000-req cross-VM fencing suite on a Virtax 0.1.28 node
verify-live:
	bash ./scripts/burst1-run.sh
	bash ./scripts/burst1-part2.sh
	bash ./scripts/burst2-bench.sh
	bash ./scripts/verify-ac7-ac8.sh
	bash ./scripts/live-1000-fence.sh
	bash ./scripts/verify-tls-and-point-scan.sh
