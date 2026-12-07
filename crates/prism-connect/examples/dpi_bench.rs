//! Benchmark all built-in `zapret2-rs` in-process DPI strategies side-by-side (`parallel` at a time).
//! Run on a machine without a VPN (otherwise probes test the VPN instead):
//! `cargo run --release -p prism-connect --example dpi_bench -- [parallel]`
use std::time::Instant;

use prism_connect::{zapret, zapret2_proxy};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let parallel: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(4).max(1);
    let all = zapret2_proxy::strategies();
    let mut node: Option<String> = None;
    let t = Instant::now();
    for (round, chunk) in all.chunks(parallel).enumerate() {
        let runs = chunk.iter().map(|s| {
            let mut node = node.clone();
            let name = s.name.clone();
            async move {
                let proxy = zapret2_proxy::Zapret2Proxy::start(0, &name, false)
                    .await
                    .expect("zapret2-rs proxy start");
                let started = Instant::now();
                let got = zapret::probe(
                    &mut node,
                    Some(&format!("socks5h://127.0.0.1:{}", proxy.port)),
                    &[],
                )
                .await;
                drop(proxy);
                (name, got, started.elapsed(), node)
            }
        });
        for (name, got, took, found) in futures_util::future::join_all(runs).await {
            if node.is_none() {
                node = found;
            }
            println!(
                "round {round}: {name:<20} YouTube {}/{} Discord {}/{}  {:.1}s",
                got.youtube,
                got.youtube_of,
                got.discord,
                got.discord_of,
                took.as_secs_f32()
            );
        }
    }
    println!(
        "all {} zapret2-rs strategies, {parallel} at a time: {:.1}s",
        all.len(),
        t.elapsed().as_secs_f32()
    );
}
