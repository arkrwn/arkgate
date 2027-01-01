//! Puts the rule packs of the folder `rules` of the repository into the
//! build. A file that does not read as a pack stops the build,
//! so a build never carries a pack that it cannot load.

use std::path::{Path, PathBuf};
use std::{env, fs};

use arkgate_config::{Format, formats};

const FOLDERS: [&str; 2] = ["default", "community"];

fn main() {
    let manifest = env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let root = Path::new(&manifest).join("../../rules");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut list = String::from("&[\n");
    for folder in FOLDERS {
        let directory = root.join(folder);
        println!("cargo:rerun-if-changed={}", directory.display());
        let entries = fs::read_dir(&directory).unwrap_or_else(|error| {
            panic!(
                "the build needs the folder `rules` of the repository, and {} cannot be read: {error}",
                directory.display()
            )
        });
        let mut files: Vec<PathBuf> = entries
            .map(|entry| entry.expect("a directory entry is readable").path())
            .filter(|path| format_of(path).is_some())
            .collect();
        files.sort();
        for path in files {
            println!("cargo:rerun-if-changed={}", path.display());
            let format = format_of(&path).expect("filtered above");
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("{} cannot be read: {error}", path.display()));
            let pack = formats::parse_pack(format, &text)
                .unwrap_or_else(|error| panic!("{} is no rule pack: {error:?}", path.display()));
            let stem = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .expect("the name of a pack file is text");
            assert!(
                pack.pack == stem,
                "{} holds the pack `{}`: a pack has the name of its file",
                path.display(),
                pack.pack
            );
            let extension = path.extension().and_then(|e| e.to_str()).expect("filtered");
            let path = path.canonicalize().expect("the file exists");
            list.push_str(&format!(
                "    ({folder:?}, {stem:?}, {extension:?}, include_str!({:?})),\n",
                path.display().to_string()
            ));
        }
    }
    list.push_str("]\n");
    let out = env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    fs::write(Path::new(&out).join("packs.rs"), list).expect("the build directory is writable");
}

/// The format of a pack file, and nothing for a README or a template.
fn format_of(path: &Path) -> Option<Format> {
    let extension = path.extension()?.to_str()?;
    Format::from_extension(extension).ok()
}
