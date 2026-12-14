fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(all(unix, feature = "service"))]
    {
        let schema = "proto/read_v1.proto";
        println!("cargo:rerun-if-changed={schema}");
        let descriptors = protox::compile([schema], ["proto"]).expect("compile read v1 schema");
        tonic_prost_build::configure()
            .compile_fds(descriptors)
            .expect("generate read v1 adapter");
    }
}
