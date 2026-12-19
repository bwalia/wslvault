fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_build::configure()
        // The server half lets tests stand up a policy-engine.
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &["../../proto/wslvault/policy/v1/service.proto"],
            &["../../proto"],
        )?;
    Ok(())
}
