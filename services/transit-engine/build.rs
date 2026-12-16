fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_build::configure()
        // Servers only for the tests' stand-in audit-service and crypto-service.
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "../../proto/wslvault/policy/v1/service.proto",
                "../../proto/wslvault/audit/v1/service.proto",
                // Transit key material is wrapped by crypto-service.
                "../../proto/wslvault/crypto/v1/service.proto",
            ],
            &["../../proto"],
        )?;
    Ok(())
}
