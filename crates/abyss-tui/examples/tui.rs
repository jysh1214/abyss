//! Run the UI on this terminal (what `abyss tui` does):
//!
//! ```text
//! cargo run -p abyss-tui --example tui -- [project-dir] [variant]
//! ```

use abyss_db::project::Project;
use abyss_tui::{run, TuiOptions};
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let project = Project::find(args.first().map(Path::new))?;
    let opts = TuiOptions { variant: args.get(1).cloned(), ..TuiOptions::default() };
    run(&project, &opts)
}
