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
            .boxed(".eidetica.service.v1.Query.operation.table")
            .compile_fds(descriptors)
            .expect("generate read v1 adapter");
    }
}
