// Written by web/build.mjs with the files beside it. Never edit it: bash web/check.sh --write writes it again.

/// The paths of the client's pages.
pub(crate) const PAGES: &[&str] = &["/"];

/// The document of each page.
const DOCUMENT: &str = include_str!("index.html");

/// What the document asks for.
pub(crate) const ASSETS: &[Asset] = &[
    Asset {
        path: "/assets/client-K4TKINI6.css",
        content_type: "text/css; charset=utf-8",
        bytes: include_bytes!("assets/client-K4TKINI6.css"),
    },
    Asset {
        path: "/assets/client-LUAJ5BH3.js",
        content_type: "text/javascript; charset=utf-8",
        bytes: include_bytes!("assets/client-LUAJ5BH3.js"),
    },
    Asset {
        path: "/assets/icon-MIBFA6RL.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!("assets/icon-MIBFA6RL.svg"),
    },
    Asset {
        path: "/assets/logo-ZCW4GVCT.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!("assets/logo-ZCW4GVCT.svg"),
    },
    Asset {
        path: "/assets/logo-dark-OJ33Y3AE.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!("assets/logo-dark-OJ33Y3AE.svg"),
    },
];
