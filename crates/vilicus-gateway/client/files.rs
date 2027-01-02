// Written by web/build.mjs with the files beside it. Never edit it: bash web/check.sh --write writes it again.

/// The paths of the client's pages.
pub(crate) const PAGES: &[&str] = &["/","/admin-recovery","/enroll","/pair","/reenroll","/check","/profile","/members","/private-destinations","/audit-sink","/additions","/alerts","/audit-log","/devices"];

/// The document of each page, by the language it is in. The first is for a browser that prefers none of them.
const DOCUMENTS: &[(&str, &str)] = &[
    ("en", include_str!("index.en.html")),
    ("fr", include_str!("index.fr.html")),
];

/// What the document asks for.
pub(crate) const ASSETS: &[Asset] = &[
    Asset {
        path: "/assets/client-BGEBIOPN.css",
        content_type: "text/css; charset=utf-8",
        bytes: include_bytes!("assets/client-BGEBIOPN.css"),
    },
    Asset {
        path: "/assets/client-ZUMEZLMW.js",
        content_type: "text/javascript; charset=utf-8",
        bytes: include_bytes!("assets/client-ZUMEZLMW.js"),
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
