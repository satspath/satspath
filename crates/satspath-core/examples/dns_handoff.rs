use satspath_core::bip353_handoff::{
    resolve_bip353_handoff, Bip353HandoffRail, Bip353HandoffRequest,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alias = std::env::args()
        .nth(1)
        .ok_or("pass a public signet BIP-353 alias")?;
    let handoff = resolve_bip353_handoff(&Bip353HandoffRequest {
        alias,
        amount_sats: 21_000,
        network: bitcoin::Network::Signet,
        rail: Bip353HandoffRail::Onchain,
    })
    .await?;
    println!("{}", serde_json::to_string_pretty(&handoff)?);
    Ok(())
}
