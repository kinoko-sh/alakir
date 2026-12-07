use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let ts = alakir_api::ts_export::export_ts_string()
        .expect("failed to render Alakir TypeScript API definitions");
    if let Some(out_path) = env::args_os().nth(1) {
        let path = PathBuf::from(out_path);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).expect("failed to create output directory");
        }
        fs::write(&path, ts).expect("failed to write TypeScript output file");
    } else {
        print!("{ts}");
    }
}
