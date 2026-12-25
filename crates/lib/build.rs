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

        // Test the extension against the generated, unextended peer, without
        // including historical bindings in production builds.
        #[cfg(feature = "testing")]
        {
            let schema = "proto/fixtures/read_v1_tag30.proto";
            println!("cargo:rerun-if-changed={schema}");
            let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("tag30");
            std::fs::create_dir_all(&out).expect("create compatibility binding directory");
            let descriptors = protox::compile([schema], ["proto"]).expect("compile tag 30 fixture");
            tonic_prost_build::configure()
                .out_dir(out)
                .compile_fds(descriptors)
                .expect("generate tag 30 compatibility bindings");
        }
    }
}
