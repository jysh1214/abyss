//! Output conventions shared by every command: bounded tables, optional JSON, paths
//! shown relative to the project root.

use abyss_db::project::Project;
use abyss_db::relocate::Places;
use abyss_db::views::Q;
use abyss_db::{Cell, Db, Table};
use anyhow::Result;

pub struct Out {
    pub json: bool,
    pub limit: Option<usize>,
    pub offset: usize,
    pub wide: bool,
    /// Where the report's files are on this machine, and how its paths are shown.
    places: Places,
}

impl Out {
    pub fn new(project: &Project, json: bool, limit: Option<usize>, offset: usize, wide: bool) -> Out {
        Out { json, limit, offset, wide, places: Places::open(project) }
    }

    pub fn places(&self) -> &Places {
        &self.places
    }

    /// Row limit for listings: `--limit`, else `default`.
    pub fn rows(&self, default: usize) -> usize {
        self.limit.unwrap_or(default)
    }

    /// Paths inside the project, relative to its root.
    pub fn short(&self, text: &str) -> String {
        self.places.short(text)
    }

    fn shorten(&self, table: &mut Table) {
        for row in &mut table.rows {
            for cell in row {
                if let Cell::Text(s) = cell {
                    if s.contains('/') {
                        *s = self.places.short(s);
                    }
                }
            }
        }
    }

    fn cell_width(&self) -> usize {
        if self.wide {
            usize::MAX
        } else {
            64
        }
    }

    /// Run a query with the current limit and offset and print it. Returns the row count.
    pub fn query(&self, db: &Db, q: &Q, empty: &str) -> Result<usize> {
        let table = q.page(db, self.rows(40), self.offset)?;
        Ok(self.table(table, empty))
    }

    pub fn table(&self, mut table: Table, empty: &str) -> usize {
        self.shorten(&mut table);
        let n = table.rows.len();
        if self.json {
            println!("{}", table.to_json());
        } else if table.is_empty() {
            println!("{empty}");
        } else {
            print!("{}", table.render(self.cell_width()));
        }
        n
    }

    /// Several small titled tables (the "everything about X" commands).
    pub fn sections(&self, heading: &str, sections: Vec<(String, Table)>, empty: &str) {
        if self.json {
            let mut map = serde_json::Map::new();
            for (title, mut table) in sections {
                self.shorten(&mut table);
                map.insert(title, table.to_json());
            }
            println!("{}", serde_json::Value::Object(map));
            return;
        }
        println!("{}", self.short(heading));
        if sections.is_empty() {
            println!("{empty}");
        }
        for (title, mut table) in sections {
            self.shorten(&mut table);
            println!("\n[{title}]");
            if table.rows.len() == 1 && table.cols.len() > 6 {
                // A single wide row reads better as key: value lines.
                for (c, v) in table.cols.iter().zip(table.rows[0].iter()) {
                    if !matches!(v, Cell::Null) {
                        println!("  {c}: {}", v.show());
                    }
                }
            } else {
                for line in table.render(self.cell_width()).lines() {
                    println!("  {line}");
                }
            }
        }
    }
}
