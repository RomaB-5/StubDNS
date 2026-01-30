# stub-dns
A tiny, high-throughput DNS stub server that answers A/AAAA queries with fixed IPs for fast local testing.

Example: `cargo run --release -- --port 53 --udp-threads 8 --tcp-worker-threads 8 --bind 127.0.0.1`.