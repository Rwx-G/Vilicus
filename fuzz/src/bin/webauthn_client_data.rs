//! Fuzz target `webauthn_client_data` of [`vilicus_fuzz::TARGETS`].

#![cfg_attr(feature = "libfuzzer", no_main)]

vilicus_fuzz::fuzz_target!();
