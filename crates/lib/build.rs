fn main() {
    #[cfg(all(unix, feature = "service"))]
    {
        let schemas = ["proto/read_v1.proto", "proto/local_v1.proto"];
        for schema in schemas {
            println!("cargo:rerun-if-changed={schema}");
        }
        let descriptors = protox::compile(schemas, ["proto"]).expect("compile service v1 schema");
        tonic_prost_build::configure()
            .bytes(".eidetica.service.v1.ReadFrame.data")
            .skip_debug([
                ".eidetica.service.v1.LocalProof",
                ".eidetica.service.v1.LoginPassword",
            ])
            .compile_fds(descriptors)
            .expect("generate service v1 adapter");
    }
}
