fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(feature = "service-read-v1")]
    {
        // Build scripts run on the host; the adapter is Unix-only on the target.
        if std::env::var_os("CARGO_CFG_UNIX").is_none() {
            return;
        }
        let schema = "proto/read_v1.proto";
        println!("cargo:rerun-if-changed={schema}");
        let descriptors = protox::compile([schema], ["proto"]).expect("compile read v1 schema");
        tonic_prost_build::configure()
            .compile_fds(descriptors)
            .expect("generate read v1 adapter");

        // Keep each frozen schema separate from the live package.
        let out_dir = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
        for fixture in ["read_v1_capture", "read_v1_blob_status"] {
            let legacy = format!("proto/fixtures/{fixture}.proto");
            println!("cargo:rerun-if-changed={legacy}");
            let fixture_dir = out_dir.join(fixture);
            std::fs::create_dir_all(&fixture_dir).expect("create v1 fixture output directory");
            let descriptors =
                protox::compile([legacy], ["proto/fixtures"]).expect("compile v1 fixture schema");
            tonic_prost_build::configure()
                .out_dir(fixture_dir)
                .build_client(false)
                .build_server(false)
                .compile_fds(descriptors)
                .expect("generate v1 fixture messages");
        }
    }
}
