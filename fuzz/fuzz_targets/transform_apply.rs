#![no_main]

use arkgate_engine::ir::{TransformOp, TransformRoute};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&choice, body)) = data.split_first() else {
        return;
    };
    let operations = vec![
        match choice % 3 {
            0 => TransformOp::Remove {
                pointer: "/a/*/b".into(),
            },
            1 => TransformOp::Rename {
                pointer: "/a/0".into(),
                to: "b".into(),
            },
            _ => TransformOp::Keep {
                pointers: vec!["/a/*/id".into()],
            },
        },
        TransformOp::Remove {
            pointer: "/items/*/secret".into(),
        },
    ];
    let route = TransformRoute {
        max_bytes: 1 << 20,
        operations,
    };
    let _ = arkgate_proxy::transform::apply(body, &route);
});
