#![cfg(feature = "std")]

use satspath_router::ark::{ArkNetwork, LiveArkAspClient};

#[tokio::test]
#[ignore = "requires HTTPS access to the public Arkade Mutinynet ASP"]
async fn public_mutinynet_asp_discovery() {
    let asp = LiveArkAspClient::new("https://mutinynet.arkade.sh", ArkNetwork::Mutinynet);
    let info = asp
        .get_asp_info()
        .await
        .expect("public ASP discovery should return valid Mutinynet parameters");

    println!("Arkade discovery passed on {}", info.network);
}
