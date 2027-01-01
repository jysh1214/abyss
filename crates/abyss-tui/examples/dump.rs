//! Print one frame of the UI as text:
//!
//! ```text
//! cargo run -p abyss-tui --example dump -- <project-dir> "<keys>" [WxH] [variant]
//! ```
//!
//! e.g. `... -- examples/demo "2 j enter" 120x40`.

use abyss_db::project::Project;
use abyss_tui::{dump, TuiOptions};
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(dir) = args.first() else {
        anyhow::bail!("usage: dump <project-dir> \"<keys>\" [WxH] [variant]");
    };
    let keys = args.get(1).map(String::as_str).unwrap_or("");
    let (width, height) = match args.get(2) {
        Some(size) => {
            let (w, h) = size.split_once('x').ok_or_else(|| anyhow::anyhow!("size must look like 120x40"))?;
            (w.parse()?, h.parse()?)
        }
        None => (120, 40),
    };
    let project = Project::find(Some(Path::new(dir)))?;
    let opts = TuiOptions { variant: args.get(3).cloned(), ..TuiOptions::default() };
    print!("{}", dump(&project, &opts, keys, width, height)?);
    Ok(())
}
