use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", &protoc);

    let proto_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto");

    let protos = [
        proto_root.join("virtax/cluster/hosted.proto"),
        proto_root.join("virtax/init/guest.proto"),
        proto_root.join("cordon/guest/status.proto"),
    ];

    for p in &protos {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&protos, &[proto_root])?;

    Ok(())
}
