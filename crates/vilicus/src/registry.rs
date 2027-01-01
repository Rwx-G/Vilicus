//! The module registry of the shipped binary (FR-22, AD-9, D144): a `const` item over the
//! modules `vilicus` ships, so a declaration the registry refuses stops the build, and the
//! capability matrix check of its tool table against `doc/capability-matrix.md`.
//!
//! V0.1 ships no module: every user-facing module is out of its scope (PRD section 6.1), and the
//! reference module is linked into `vilicus-testbed` only (D102). A shipped module joins by its
//! declaration in [`REGISTRY`], which brings its tools and the matrix sections it claims under
//! the check.
//!
//! `main` starts the Core with [`HANDLERS`] (Story 5.1), and nothing else of the binary makes a
//! registry.

use vilicus_core::handlers::Handlers;
use vilicus_core::registry::Registry;

/// The modules the binary ships.
pub(crate) const REGISTRY: Registry = match Registry::new(&[]) {
    Ok(registry) => registry,
    Err(error) => panic!("{}", error.rule()),
};

/// The code of the modules the binary ships, bound to their declarations (AD-9): a module whose
/// tool, undo handler or consumer has no function stops the build.
pub(crate) const HANDLERS: Handlers = match Handlers::new(REGISTRY, &[]) {
    Ok(handlers) => handlers,
    Err(error) => panic!("{}", error.rule()),
};

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use vilicus_core::registry::CapabilityMatrix;

    use super::{HANDLERS, REGISTRY};

    /// Story 3.9: the handler table binds the code of every module the binary ships.
    #[test]
    fn the_handler_table_binds_every_shipped_module() {
        assert_eq!(HANDLERS.registry().modules(), REGISTRY.modules());
        for module in REGISTRY.modules() {
            if !module.tools.is_empty() || !module.consumers.is_empty() {
                assert!(HANDLERS.code(module.name).is_some(), "{}", module.name);
            }
        }
    }

    /// The capability matrix check of AD-9 on the shipped binary (Story 3.3, AC2): its tool table
    /// and `doc/capability-matrix.md` agree in both directions, and the matrix reads back.
    #[test]
    fn the_shipped_tool_table_matches_the_capability_matrix() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../doc/capability-matrix.md");
        let text = std::fs::read_to_string(path).expect("read doc/capability-matrix.md");
        if let Err(error) = CapabilityMatrix::check(&text, &REGISTRY) {
            panic!("{error}");
        }
    }

    /// Story 10.4 (I5): that no tool reads what is another member's is shown over every tool of a registry of tests
    /// (`pipeline::tests::isolation` of the Core). The first module with a tool has to bring that test over this registry,
    /// and then takes this one away.
    #[test]
    fn no_shipped_tool_is_without_a_test_of_its_isolation() {
        for module in REGISTRY.modules() {
            assert!(module.tools.is_empty(), "{}", module.name);
        }
    }

    /// The write path fuzz test of Story 3.4 (D98, I40) on the shipped modules: every insert and
    /// update of every table refuses values outside their declarations and leaves the file
    /// unchanged.
    #[test]
    fn every_shipped_write_path_refuses_values_outside_its_declaration() {
        let directory =
            std::env::temp_dir().join(format!("vilicus-shipped-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("create the scratch directory");
        let report = REGISTRY
            .fuzz_write_paths(
                &directory,
                &vilicus_core::testing::sqlcipher_key_text([0x6b; 32]),
                0x5419_7ed0,
                256,
            )
            .unwrap_or_else(|error| panic!("{error}"));
        let tables: usize = REGISTRY
            .modules()
            .iter()
            .map(|module| module.tables.len())
            .sum();
        assert_eq!(
            report.paths.len(),
            2 * tables,
            "an insert and an update per table"
        );
        if tables > 0 {
            assert!(report.refused > 0 && report.accepted > 0, "{report:?}");
        }
        std::fs::remove_dir_all(&directory).expect("remove the scratch directory");
    }

    /// Every Rust source file of the binary, with its text.
    fn sources(directory: &Path, found: &mut Vec<(PathBuf, String)>) {
        for entry in std::fs::read_dir(directory).expect("read the source directory") {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path).expect("read a source file");
                found.push((path, text));
            }
        }
    }

    /// The binary builds its registry here only, so the checks of this module are those of the
    /// registry `main` starts the Core with (Story 3.3 review, minor 1).
    #[test]
    fn the_binary_starts_the_core_with_this_registry_only() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&directory, &mut files);
        let mut starts = 0;
        for (path, text) in &files {
            if path.ends_with("registry.rs") {
                continue;
            }
            assert!(
                !text.contains("Registry::new(") && !text.contains("Handlers::new("),
                "{} builds a registry outside registry.rs",
                path.display()
            );
            starts += text.matches("vilicus_core::process::run(").count();
        }
        assert_eq!(starts, 1);
        let main = files.iter().find(|(path, _)| path.ends_with("main.rs"));
        let main = &main.expect("main.rs").1;
        assert!(main.contains("vilicus_core::process::run(registry::HANDLERS)"));
        assert!(
            !main.contains("#[cfg(test)]"),
            "the registry is the binary's"
        );
    }
}
