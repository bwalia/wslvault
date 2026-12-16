fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The server half serves the tests' in-process audit-service.
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &["../../proto/wslvault/audit/v1/service.proto"],
            &["../../proto"],
        )?;
    Ok(())
}
