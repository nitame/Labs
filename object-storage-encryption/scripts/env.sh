# Source me from the lab root, in every client terminal:   source scripts/env.sh
# (`source` runs the file in YOUR shell, so the `export`s below stay set afterwards.)

export LAB_ROOT="$(pwd)"

# Credentials of the S3 server. The `aws` CLI and the Rust SDK both read these standard variables.
export AWS_ACCESS_KEY_ID=labaccess
export AWS_SECRET_ACCESS_KEY=labsecretlabsecret
export AWS_DEFAULT_REGION=us-east-1
# Where the S3 server listens. Both the `aws` CLI and the Rust SDK honour this variable.
export AWS_ENDPOINT_URL=http://127.0.0.1:9000
# Where the `spy` proxy listens (Part 3). Use it per command:  AWS_ENDPOINT_URL=$SPY_URL lab ...
export SPY_URL=http://127.0.0.1:9001
# Recent SDKs add extra checksums by default; this server does not need them, so only send when required.
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
export AWS_RESPONSE_CHECKSUM_VALIDATION=when_required

export BUCKET=lab
export LAB_DATA="$LAB_ROOT/data"   # where the server keeps its bytes (what a thief of the disk would get)
export LAB_KEYS="$LAB_ROOT/keys"   # every key of the lab, as plain files (we pretend this is a safe place)
export LAB_LOGS="$LAB_ROOT/logs"   # server log (JSON lines), see scripts/server-log.sh

# Makes the `lab` and `spy` commands (built by `cargo build`) available by name.
export PATH="$LAB_ROOT/target/debug:$PATH"
