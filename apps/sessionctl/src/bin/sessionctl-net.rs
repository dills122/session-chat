#![forbid(unsafe_code)]

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

#[tokio::main]
async fn main() {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let result = match arguments.as_slice() {
        [mode, source, destination] if mode == "import" => {
            if sessionctl::import_network_invitation(Path::new(source), Path::new(destination))
                .is_err()
            {
                eprintln!(
                    "sessionctl-net: invitation import failed. Check file access, invitation validity and a new absolute destination."
                );
                std::process::exit(1);
            }
            println!("invitation_import=complete");
            return;
        }
        [mode, root] if mode == "host" => sessionctl::run_network_host(PathBuf::from(root)).await,
        [mode, host, invitation, root] if mode == "join" => {
            let Some(host) = host.to_str() else {
                unsupported();
            };
            sessionctl::run_network_join(host, PathBuf::from(invitation), PathBuf::from(root)).await
        }
        _ => unsupported(),
    };
    if result.is_err() {
        eprintln!("sessionctl-net: Fast network proof failed");
        std::process::exit(1);
    }
}

fn unsupported() -> ! {
    eprintln!(
        "usage: sessionctl-net host <absolute-new-state-dir> | join <host-endpoint-id> <absolute-invitation-file> <absolute-new-state-dir> | import <absolute-download> <absolute-new-invitation-file>"
    );
    std::process::exit(2);
}
