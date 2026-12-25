//! Fuzz target `external_html` of [`vilicus_fuzz::TARGETS`].

#![cfg_attr(feature = "libfuzzer", no_main)]

vilicus_fuzz::fuzz_target!();
